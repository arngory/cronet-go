package cronet

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/pipe"
)

type BidirectionalConn struct {
	ctx              context.Context
	abortContext     context.Context
	stream           BidirectionalStream
	logger           logger.ContextLogger
	cancelled        bool
	readWaitHeaders  bool
	writeWaitHeaders bool
	access           sync.Mutex
	close            chan struct{}
	done             chan struct{}
	err              error
	ready            chan struct{}
	handshake        chan struct{}
	read             chan int
	write            chan struct{}
	headers          map[string]string
	responseHeader   http.Header
	readSemaphore    chan struct{}
	writeSemaphore   chan struct{}
	readDone         chan struct{}
	writeDone        chan struct{}
	doneOnce         sync.Once
	readDoneOnce     sync.Once
	writeDoneOnce    sync.Once
	onTerminate      func()
	readDeadline     pipe.Deadline
	writeDeadline    pipe.Deadline
	// writeEnded: CloseWrite has ended the request's side; read and written under writeSemaphore
	writeEnded bool
	// endBuffer is what the write that ends the request's side points at: the library refuses a null buffer, even
	// for no bytes, and keeps the pointer until OnWriteCompleted
	endBuffer [1]byte
	// halfCloseLinger: see SetHalfCloseLinger. The rest of the linger's state is under access: whether CloseWrite has
	// ended the request's side, the linger's timer, when its time runs out, and the error the stream ends with once
	// it has. The time runs only while a read waits for the server (reading): it runs out a linger after the later of
	// the request's end and the start of the read that waits; the timer looks when it fires. lingering is set while
	// the linger runs, so that a read of a stream without one takes no lock for it; reading is set by Read, under
	// access where the linger runs, and cleared by Read once it returns and by OnReadCompleted, without it
	halfCloseLinger time.Duration
	halfClosed      bool
	lingerTimer     *time.Timer
	lingerUntil     time.Time
	lingerErr       error
	lingering       atomic.Bool
	reading         atomic.Bool
}

// ErrHalfCloseLinger is what Read returns on a stream cancelled for its linger (SetHalfCloseLinger): after CloseWrite
// the server sent nothing for that long while the stream was being read.
var ErrHalfCloseLinger = E.Extend(os.ErrDeadlineExceeded, "half-closed stream: nothing from the server")

// SetHalfCloseLinger bounds how long a stream stays half-closed with nothing coming: once CloseWrite has ended the
// request's side, a stream whose Read waits for linger with no byte of the response coming is cancelled (as by Close:
// a reset to the server), and its Read fails with ErrHalfCloseLinger. The time runs only while a Read waits: what the
// server sent while nobody read waits in the library's buffers for the next Read, however late it comes, so an app
// that is slow to read is not taken for a silent server, and an answer that keeps coming is never cut. A stream whose
// request's side was not ended is not touched. Zero or less, the default, is no bound: the stream then lasts until the
// server ends it or it is closed.
//
// It is meant to be set before CloseWrite. Set later it takes effect at once: zero or less stops a linger that runs,
// and a positive linger starts one, or changes the one that runs, with its time counted from the call.
//
// Why bound it: a server (a proxy's destination behind it) that takes the end of the request and neither answers nor
// ends keeps the stream for good otherwise, and with it one of the session's concurrent streams and the session
// itself, which does not go idle while a stream is open.
func (c *BidirectionalConn) SetHalfCloseLinger(linger time.Duration) {
	c.access.Lock()
	defer c.access.Unlock()
	c.halfCloseLinger = linger
	if c.halfClosed {
		c.lingerLocked()
	}
}

// lingerLocked starts the linger of a stream whose request's side has ended, or restarts it with the time it is set
// to now, or stops it if that is none.
func (c *BidirectionalConn) lingerLocked() {
	if c.halfCloseLinger <= 0 {
		c.lingering.Store(false)
		if c.lingerTimer != nil {
			c.lingerTimer.Stop()
		}
		return
	}
	if c.cancelled {
		return
	}
	c.lingerUntil = time.Now().Add(c.halfCloseLinger)
	c.lingering.Store(true)
	if c.lingerTimer == nil {
		c.lingerTimer = time.AfterFunc(c.halfCloseLinger, c.lingerExpired)
	} else {
		c.lingerTimer.Reset(c.halfCloseLinger)
	}
}

// lingerExpired runs when the linger's timer fires: the stream is cancelled if a read has waited the whole linger.
// Else the timer waits for what is left of the time of the read that waits, or, with none waiting, a whole linger: a
// read that starts later runs out no sooner. It judges the stream as it is when it gets access, so that a fire
// that a Stop or a Reset came too late for does no harm.
func (c *BidirectionalConn) lingerExpired() {
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.done:
		return
	case <-c.close:
		return
	default:
	}
	if c.cancelled || !c.lingering.Load() {
		return
	}
	if !c.reading.Load() {
		c.lingerTimer.Reset(c.halfCloseLinger)
		return
	}
	if left := time.Until(c.lingerUntil); left > 0 {
		c.lingerTimer.Reset(left)
		return
	}
	c.logger.DebugContext(c.ctx, "half-closed stream: nothing from the server for ", c.halfCloseLinger, ", cancelled")
	c.lingerErr = ErrHalfCloseLinger
	c.cancelLocked()
}

// startReading marks a Read that waits for the server; the caller clears reading when the Read returns. Where the
// linger runs, its time starts there: under access, before the mark, so that the timer never sees a read waiting
// with the time of an earlier one. Where it does not, a linger that starts later starts its time itself.
func (c *BidirectionalConn) startReading() {
	if !c.lingering.Load() {
		c.reading.Store(true)
		return
	}
	c.access.Lock()
	if c.lingering.Load() {
		c.lingerUntil = time.Now().Add(c.halfCloseLinger)
	}
	c.reading.Store(true)
	c.access.Unlock()
}

func (e StreamEngine) CreateConn(ctx context.Context, l logger.ContextLogger, readWaitHeaders bool, writeWaitHeaders bool) *BidirectionalConn {
	conn := &BidirectionalConn{
		ctx:              ctx,
		abortContext:     context.Background(),
		logger:           l,
		readWaitHeaders:  readWaitHeaders,
		writeWaitHeaders: writeWaitHeaders,
		close:            make(chan struct{}),
		done:             make(chan struct{}),
		ready:            make(chan struct{}),
		handshake:        make(chan struct{}),
		read:             make(chan int),
		write:            make(chan struct{}),
		readSemaphore:    make(chan struct{}, 1),
		writeSemaphore:   make(chan struct{}, 1),
		readDone:         make(chan struct{}),
		writeDone:        make(chan struct{}),
		readDeadline:     pipe.MakeDeadline(),
		writeDeadline:    pipe.MakeDeadline(),
	}
	conn.readSemaphore <- struct{}{}
	conn.writeSemaphore <- struct{}{}
	conn.stream = e.CreateStream(&bidirectionalHandler{BidirectionalConn: conn})
	return conn
}

func (c *BidirectionalConn) waitReady(waitHeaders bool, deadline <-chan struct{}) error {
	var gate <-chan struct{}
	if waitHeaders {
		gate = c.handshake
	} else {
		gate = c.ready
	}
	select {
	case <-gate:
		return nil
	default:
	}
	select {
	case <-gate:
		return nil
	case <-c.done:
		return c.err
	case <-c.close:
		return net.ErrClosed
	case <-deadline:
		return os.ErrDeadlineExceeded
	case <-c.abortContext.Done():
		c.Close()
		return c.abortContext.Err()
	}
}

func (c *BidirectionalConn) Start(method string, url string, headers map[string]string, priority int, endOfStream bool) error {
	c.access.Lock()
	if !c.stream.Start(method, url, headers, priority, endOfStream) {
		c.access.Unlock()
		c.terminate(os.ErrInvalid)
		return os.ErrInvalid
	}
	c.access.Unlock()
	return nil
}

func (c *BidirectionalConn) cancelLocked() {
	if c.cancelled {
		return
	}
	c.cancelled = true
	c.stream.Cancel()
}

func (c *BidirectionalConn) terminate(err error) {
	var onTerminate func()
	c.access.Lock()
	c.readDoneOnce.Do(func() { close(c.readDone) })
	c.writeDoneOnce.Do(func() { close(c.writeDone) })
	c.cancelled = true
	if c.lingerTimer != nil {
		c.lingerTimer.Stop()
	}
	c.doneOnce.Do(func() {
		c.err = err
		close(c.done)
		onTerminate = c.onTerminate
		c.stream.Destroy()
		cleanupBidirectionalStream(c.stream.ptr)
	})
	c.access.Unlock()

	if onTerminate != nil {
		onTerminate()
	}
}

func (c *BidirectionalConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}

	select {
	case <-c.close:
		return 0, net.ErrClosed
	case <-c.done:
		return 0, c.err
	case <-c.readSemaphore:
	}
	defer func() { c.readSemaphore <- struct{}{} }()
	c.startReading()
	defer c.reading.Store(false)

	if err := c.waitReady(c.readWaitHeaders, c.readDeadline.Wait()); err != nil {
		return 0, err
	}

	c.access.Lock()
	select {
	case <-c.close:
		c.access.Unlock()
		return 0, net.ErrClosed
	case <-c.done:
		c.access.Unlock()
		return 0, c.err
	default:
	}
	c.stream.Read(p)
	c.access.Unlock()

	select {
	case bytesRead := <-c.read:
		return bytesRead, nil
	case <-c.readDeadline.Wait():
		c.access.Lock()
		c.cancelLocked()
		c.access.Unlock()
		for {
			select {
			case <-c.read:
			case <-c.done:
				return 0, os.ErrDeadlineExceeded
			}
		}
	case <-c.done:
		<-c.readDone
		return 0, c.err
	case <-c.close:
		<-c.readDone
		return 0, net.ErrClosed
	}
}

func (c *BidirectionalConn) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}

	select {
	case <-c.close:
		return 0, net.ErrClosed
	case <-c.done:
		return 0, c.err
	case <-c.writeSemaphore:
	}
	defer func() { c.writeSemaphore <- struct{}{} }()

	if c.writeEnded {
		return 0, io.ErrClosedPipe
	}

	if err := c.waitReady(c.writeWaitHeaders, c.writeDeadline.Wait()); err != nil {
		return 0, err
	}

	c.access.Lock()
	select {
	case <-c.close:
		c.access.Unlock()
		return 0, net.ErrClosed
	case <-c.done:
		c.access.Unlock()
		return 0, c.err
	default:
	}
	c.stream.Write(p, false)
	c.access.Unlock()

	select {
	case <-c.write:
		return len(p), nil
	case <-c.writeDeadline.Wait():
		c.access.Lock()
		c.cancelLocked()
		c.access.Unlock()
		for {
			select {
			case <-c.write:
			case <-c.done:
				return 0, os.ErrDeadlineExceeded
			}
		}
	case <-c.done:
		<-c.writeDone
		return 0, c.err
	case <-c.close:
		<-c.writeDone
		return 0, net.ErrClosed
	}
}

// CloseWrite ends the request's side of the stream and leaves the response's open, as a TCP connection's CloseWrite
// does: the server reads the end of the request (END_STREAM over HTTP/2, the stream's FIN over HTTP/3) and may go on
// answering, and Read returns what it sends until it ends the stream. Close cancels the stream instead, with
// whatever of the request and the response is still on its way. A stream that has not opened yet is waited for, as a
// write is, so the request leaves before its end does. A Write after it fails with io.ErrClosedPipe; a second
// CloseWrite does nothing. On a stream the server has already ended it returns nil: there is no side left to end.
// How long the stream may then stay with nothing coming from the server: SetHalfCloseLinger.
func (c *BidirectionalConn) CloseWrite() error {
	select {
	case <-c.close:
		return net.ErrClosed
	case <-c.done:
		return endedError(c.err)
	case <-c.writeSemaphore:
	}
	defer func() { c.writeSemaphore <- struct{}{} }()

	if c.writeEnded {
		return nil
	}

	if err := c.waitReady(c.writeWaitHeaders, c.writeDeadline.Wait()); err != nil {
		return endedError(err)
	}

	c.access.Lock()
	select {
	case <-c.close:
		c.access.Unlock()
		return net.ErrClosed
	case <-c.done:
		c.access.Unlock()
		return endedError(c.err)
	default:
	}
	c.writeEnded = true
	c.stream.End(&c.endBuffer[0])
	c.halfClosed = true
	c.lingerLocked()
	c.access.Unlock()

	select {
	case <-c.write:
		return nil
	case <-c.writeDeadline.Wait():
		c.access.Lock()
		c.cancelLocked()
		c.access.Unlock()
		for {
			select {
			case <-c.write:
			case <-c.done:
				return os.ErrDeadlineExceeded
			}
		}
	case <-c.done:
		<-c.writeDone
		return endedError(c.err)
	case <-c.close:
		<-c.writeDone
		return net.ErrClosed
	}
}

// endedError is the error of ending the request's side of a stream that is over: none if it ended as a stream
// does, with the server's end of it.
func endedError(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}

func (c *BidirectionalConn) Done() <-chan struct{} {
	return c.done
}

func (c *BidirectionalConn) setOnTerminate(fn func()) {
	c.access.Lock()
	select {
	case <-c.done:
		c.access.Unlock()
		fn()
		return
	default:
	}
	c.onTerminate = fn
	c.access.Unlock()
}

func (c *BidirectionalConn) Err() error {
	return c.err
}

func (c *BidirectionalConn) Close() error {
	c.access.Lock()

	select {
	case <-c.close:
		c.access.Unlock()
		return net.ErrClosed
	case <-c.done:
		c.access.Unlock()
		return nil
	default:
	}

	close(c.close)
	c.cancelLocked()
	c.access.Unlock()
	return nil
}

func (c *BidirectionalConn) LocalAddr() net.Addr {
	return nil
}

func (c *BidirectionalConn) RemoteAddr() net.Addr {
	return nil
}

func (c *BidirectionalConn) SetDeadline(t time.Time) error {
	c.SetReadDeadline(t)
	c.SetWriteDeadline(t)
	return nil
}

func (c *BidirectionalConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *BidirectionalConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Set(t)
	return nil
}

func (c *BidirectionalConn) WaitForHeaders() (map[string]string, error) {
	return c.WaitForHeadersContext(context.Background())
}

func (c *BidirectionalConn) WaitForHeadersContext(ctx context.Context) (map[string]string, error) {
	select {
	case <-c.handshake:
		return c.headers, nil
	default:
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.handshake:
		return c.headers, nil
	case <-c.done:
		return c.headersAfterEnd(c.err)
	case <-c.close:
		return nil, net.ErrClosed
	case <-c.abortContext.Done():
		c.Close()
		return nil, c.abortContext.Err()
	}
}

// headersAfterEnd returns the response headers if they came before the stream ended, and err if not. A server that
// refuses a CONNECT answers and may end the stream at once; whichever of the two the select above saw first, the
// answer is what the caller waits for.
func (c *BidirectionalConn) headersAfterEnd(err error) (map[string]string, error) {
	select {
	case <-c.handshake:
		return c.headers, nil
	default:
		return nil, err
	}
}

// ResponseHeader returns the header fields of the response, every value of each, pseudo-headers (":status") left
// out, once the response headers have come (empty if there are none); nil before. The caller may change the returned
// copy.
func (c *BidirectionalConn) ResponseHeader() http.Header {
	select {
	case <-c.handshake:
		if c.responseHeader == nil {
			return http.Header{}
		}
		return c.responseHeader.Clone()
	default:
		return nil
	}
}

type bidirectionalHandler struct {
	*BidirectionalConn
	readyOnce     sync.Once
	handshakeOnce sync.Once
}

func (c *bidirectionalHandler) OnStreamReady(stream BidirectionalStream) {
	c.readyOnce.Do(func() { close(c.ready) })
}

// onResponseHeaderList is called just before OnResponseHeadersReceived, which publishes what it stores.
func (c *bidirectionalHandler) onResponseHeaderList(header http.Header) {
	c.responseHeader = header
}

func (c *bidirectionalHandler) OnResponseHeadersReceived(stream BidirectionalStream, headers map[string]string, negotiatedProtocol string) {
	c.headers = headers
	c.logger.DebugContext(c.ctx, "response received, protocol: ", negotiatedProtocol, ", status: ", headers[":status"])
	c.handshakeOnce.Do(func() { close(c.handshake) })
}

func (c *bidirectionalHandler) OnReadCompleted(stream BidirectionalStream, bytesRead int) {
	// what the server sent is here, or its end: the read waits no longer, and from here on the linger's timer can
	// only find it so (the bytes go to Read whatever the timer does next)
	c.reading.Store(false)
	if bytesRead == 0 {
		c.terminate(io.EOF)
		return
	}

	select {
	case <-c.close:
		c.readDoneOnce.Do(func() { close(c.readDone) })
	case <-c.done:
		c.readDoneOnce.Do(func() { close(c.readDone) })
	case c.read <- bytesRead:
	}
}

func (c *bidirectionalHandler) OnWriteCompleted(stream BidirectionalStream) {
	select {
	case <-c.close:
		c.writeDoneOnce.Do(func() { close(c.writeDone) })
	case <-c.done:
		c.writeDoneOnce.Do(func() { close(c.writeDone) })
	case c.write <- struct{}{}:
	}
}

func (c *bidirectionalHandler) OnResponseTrailersReceived(stream BidirectionalStream, trailers map[string]string) {
}

func (c *bidirectionalHandler) OnSucceeded(stream BidirectionalStream) {
	c.terminate(io.EOF)
}

func (c *bidirectionalHandler) OnFailed(stream BidirectionalStream, netError int) {
	c.logger.WarnContext(c.ctx, "stream failed: ", NetError(netError))
	c.terminate(NetError(netError))
}

func (c *bidirectionalHandler) OnCanceled(stream BidirectionalStream) {
	c.logger.DebugContext(c.ctx, "stream canceled")
	// under access: the linger sets its error and cancels in one hold of it
	c.access.Lock()
	err := c.lingerErr
	c.access.Unlock()
	if err == nil {
		err = context.Canceled
	}
	c.terminate(err)
}
