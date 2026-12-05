package cronet

import (
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/rw"
)

const (
	paddingCount        = 8
	maxPaddingChunkSize = 65535
)

func generatePaddingHeader() string {
	paddingLen := rand.Intn(32) + 30
	padding := make([]byte, paddingLen)
	bits := rand.Uint64()
	for i := 0; i < 16; i++ {
		padding[i] = "!#$()+<>?@[]^`{}"[bits&15]
		bits >>= 4
	}
	for i := 16; i < paddingLen; i++ {
		padding[i] = '~'
	}
	return string(padding)
}

type paddingConn struct {
	mu               sync.Mutex
	readPadding      int
	writePadding     int
	readRemaining    int
	paddingRemaining int
}

// applyPaddingTypeReply adjusts padding framing according to the server's
// "padding-type-reply" response header ("0" = kNone, "1" = kVariant1).
// Missing or unrecognized values preserve the default kVariant1 framing.
func (p *paddingConn) applyPaddingTypeReply(reply string) {
	if strings.TrimSpace(reply) != "0" {
		return
	}
	p.mu.Lock()
	if p.readPadding == 0 && p.readRemaining == 0 && p.paddingRemaining == 0 {
		p.readPadding = paddingCount
	}
	if p.writePadding == 0 {
		p.writePadding = paddingCount
	}
	p.mu.Unlock()
}

func (p *paddingConn) readWithPadding(reader io.Reader, buffer []byte) (n int, err error) {
	p.mu.Lock()
	readRemaining := p.readRemaining
	paddingRemaining := p.paddingRemaining
	readPadding := p.readPadding
	p.mu.Unlock()
	if readRemaining > 0 {
		if len(buffer) > readRemaining {
			buffer = buffer[:readRemaining]
		}
		n, err = reader.Read(buffer)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.readRemaining -= n
		p.mu.Unlock()
		return
	}
	if paddingRemaining > 0 {
		err = rw.SkipN(reader, paddingRemaining)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.paddingRemaining = 0
		p.mu.Unlock()
	}
	if readPadding < paddingCount {
		var paddingHeader []byte
		if len(buffer) >= 3 {
			paddingHeader = buffer[:3]
		} else {
			paddingHeader = make([]byte, 3)
		}
		_, err = io.ReadFull(reader, paddingHeader)
		if err != nil {
			return
		}
		originalDataSize := int(binary.BigEndian.Uint16(paddingHeader[:2]))
		paddingSize := int(paddingHeader[2])
		if len(buffer) > originalDataSize {
			buffer = buffer[:originalDataSize]
		}
		n, err = reader.Read(buffer)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.readPadding++
		p.readRemaining = originalDataSize - n
		p.paddingRemaining = paddingSize
		p.mu.Unlock()
		return
	}
	return reader.Read(buffer)
}

func (p *paddingConn) writeWithPadding(writer io.Writer, data []byte) (n int, err error) {
	p.mu.Lock()
	shouldPad := p.writePadding < paddingCount
	if shouldPad {
		p.writePadding++
	}
	p.mu.Unlock()
	if shouldPad {
		paddingSize := rand.Intn(256)
		buffer := buf.NewSize(3 + len(data) + paddingSize)
		defer buffer.Release()
		header := buffer.Extend(3)
		binary.BigEndian.PutUint16(header, uint16(len(data)))
		header[2] = byte(paddingSize)
		common.Must1(buffer.Write(data))
		if paddingSize > 0 {
			common.Must(buffer.WriteZeroN(paddingSize))
		}
		_, err = writer.Write(buffer.Bytes())
		if err == nil {
			n = len(data)
		}
		return
	}
	return writer.Write(data)
}

func (p *paddingConn) writeBufferWithPadding(writer io.Writer, buffer *buf.Buffer) error {
	p.mu.Lock()
	if p.writePadding >= paddingCount {
		p.mu.Unlock()
		return common.Error(writer.Write(buffer.Bytes()))
	}
	bufferLen := buffer.Len()
	if bufferLen > maxPaddingChunkSize {
		p.mu.Unlock()
		_, err := p.writeChunked(writer, buffer.Bytes())
		return err
	}
	p.writePadding++
	p.mu.Unlock()
	paddingSize := rand.Intn(256)
	header := buffer.ExtendHeader(3)
	binary.BigEndian.PutUint16(header, uint16(bufferLen))
	header[2] = byte(paddingSize)
	if paddingSize > 0 {
		common.Must(buffer.WriteZeroN(paddingSize))
	}
	return common.Error(writer.Write(buffer.Bytes()))
}

func (p *paddingConn) writeChunked(writer io.Writer, data []byte) (n int, err error) {
	for len(data) > 0 {
		var chunk []byte
		if len(data) > maxPaddingChunkSize {
			chunk = data[:maxPaddingChunkSize]
			data = data[maxPaddingChunkSize:]
		} else {
			chunk = data
			data = nil
		}
		var written int
		written, err = p.writeWithPadding(writer, chunk)
		n += written
		if err != nil {
			return
		}
	}
	return
}

func (p *paddingConn) frontHeadroom() int {
	p.mu.Lock()
	writePadding := p.writePadding
	p.mu.Unlock()
	if writePadding < paddingCount {
		return 3
	}
	return 0
}

func (p *paddingConn) rearHeadroom() int {
	p.mu.Lock()
	writePadding := p.writePadding
	p.mu.Unlock()
	if writePadding < paddingCount {
		return 255
	}
	return 0
}

func (p *paddingConn) writerMTU() int {
	p.mu.Lock()
	writePadding := p.writePadding
	p.mu.Unlock()
	if writePadding < paddingCount {
		return maxPaddingChunkSize
	}
	return 0
}

func (p *paddingConn) readerReplaceable() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readPadding == paddingCount
}

func (p *paddingConn) writerReplaceable() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.writePadding == paddingCount
}

type NaiveConn interface {
	net.Conn
	// Handshake waits for the response to the CONNECT of the stream. A status other than 200 is a *ConnectError.
	Handshake() error
	// HandshakeContext is Handshake, given up when ctx is done.
	HandshakeContext(ctx context.Context) error
	// ResponseHeader returns the header fields of the response to the CONNECT, every value of each, pseudo-headers
	// left out, once Handshake has seen a 200; nil before. The caller may change the returned copy.
	ResponseHeader() http.Header
	// CloseWrite ends the client's side of the tunnel and leaves the server's open (BidirectionalConn.CloseWrite): the
	// server half-closes the destination, as a client's FIN would, and what the destination still sends is read to
	// its end. The CONNECT leaves before it, also when nothing was written.
	CloseWrite() error
}

// ConnectError is the error of a CONNECT that the server answered, with a status other than 200.
type ConnectError struct {
	// Status is the status code of the response, 0 if it had none that reads as a number.
	Status int
	// Header holds the header fields of the response, every value of each, pseudo-headers left out; never nil.
	Header http.Header
}

func (e *ConnectError) Error() string {
	return "unexpected response status: " + strconv.Itoa(e.Status)
}

// connectResult reads the response to a CONNECT: nil for a 200, a *ConnectError for another status.
func connectResult(conn *BidirectionalConn, headers map[string]string) error {
	status := headers[":status"]
	if status == "200" {
		return nil
	}
	code, err := strconv.Atoi(status)
	if err != nil {
		code = 0
	}
	header := conn.ResponseHeader()
	if header == nil {
		header = http.Header{}
	}
	return &ConnectError{Status: code, Header: header}
}

type naiveConn struct {
	net.Conn
	ctx    context.Context
	conn   *BidirectionalConn
	logger logger.ContextLogger
	// paddingTypeRequested is set when the CONNECT carried padding-type-request: only then does a
	// padding-type-reply change the framing, never on a reply the client did not ask for.
	paddingTypeRequested bool
	paddingConn
}

// NewNaiveConn wraps conn, the stream of a CONNECT to a naive server, in naive's padding framing (kVariant1). It never
// applies a padding-type-reply: the framing stays kVariant1 whatever the response says. A caller that sends
// padding-type-request itself must handle the reply: after padding-type-reply: 0 the server neither pads nor expects
// padding, which this conn does not follow.
func NewNaiveConn(ctx context.Context, conn *BidirectionalConn, l logger.ContextLogger) NaiveConn {
	return newNaiveConn(ctx, conn, l, false)
}

func newNaiveConn(ctx context.Context, conn *BidirectionalConn, l logger.ContextLogger, paddingTypeRequested bool) *naiveConn {
	return &naiveConn{Conn: conn, ctx: ctx, conn: conn, logger: l, paddingTypeRequested: paddingTypeRequested}
}

func (c *naiveConn) Handshake() error {
	headers, err := c.conn.WaitForHeaders()
	return c.handshakeResult(headers, err)
}

func (c *naiveConn) HandshakeContext(ctx context.Context) error {
	headers, err := c.conn.WaitForHeadersContext(ctx)
	return c.handshakeResult(headers, err)
}

func (c *naiveConn) handshakeResult(headers map[string]string, err error) error {
	if err == nil {
		err = connectResult(c.conn, headers)
	}
	if err != nil {
		c.logger.WarnContext(c.ctx, "handshake failed: ", err)
		return err
	}
	if c.paddingTypeRequested {
		for k, v := range headers {
			if strings.EqualFold(k, "padding-type-reply") {
				c.applyPaddingTypeReply(v)
				break
			}
		}
	}
	c.logger.DebugContext(c.ctx, "handshake succeeded")
	return nil
}

func (c *naiveConn) ResponseHeader() http.Header {
	header := c.conn.ResponseHeader()
	if header == nil || c.conn.headers[":status"] != "200" {
		return nil
	}
	return header
}

func (c *naiveConn) CloseWrite() error {
	return baderror.WrapH2(c.conn.CloseWrite())
}

func (c *naiveConn) Read(p []byte) (n int, err error) {
	n, err = c.readWithPadding(c.Conn, p)
	return n, baderror.WrapH2(err)
}

func (c *naiveConn) Write(p []byte) (n int, err error) {
	n, err = c.writeChunked(c.Conn, p)
	return n, baderror.WrapH2(err)
}

func (c *naiveConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	err := c.writeBufferWithPadding(c.Conn, buffer)
	return baderror.WrapH2(err)
}

func (c *naiveConn) FrontHeadroom() int      { return c.frontHeadroom() }
func (c *naiveConn) RearHeadroom() int       { return c.rearHeadroom() }
func (c *naiveConn) WriterMTU() int          { return c.writerMTU() }
func (c *naiveConn) Upstream() any           { return c.Conn }
func (c *naiveConn) ReaderReplaceable() bool { return c.readerReplaceable() }
func (c *naiveConn) WriterReplaceable() bool { return c.writerReplaceable() }
