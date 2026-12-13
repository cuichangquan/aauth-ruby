package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"time"
)

// One JSON value per line. This bridge carries only synthetic credentials over
// private stdio, never logs the values, and has no network fallback.
type message struct {
	Operation string            `json:"operation"`
	URL       string            `json:"url,omitempty"`
	Method    string            `json:"method,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      []byte            `json:"body,omitempty"`
	Status    int               `json:"status,omitempty"`
	Now       int64             `json:"now,omitempty"`
	Token     string            `json:"token,omitempty"`
	KeyPEM    string            `json:"key_pem,omitempty"`
	Issuer    string            `json:"issuer,omitempty"`
	Subject   string            `json:"subject,omitempty"`
}

type rubyBridge struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	in     io.WriteCloser
	writer *json.Encoder
	reader *bufio.Scanner
}

func startRuby(path string) *rubyBridge {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, path, "bridge.rb")
	in := must(cmd.StdinPipe())
	out := must(cmd.StdoutPipe())
	cmd.Stderr = os.Stderr
	if cmd.Start() != nil {
		cancel()
		log.Fatal("failed to start Ruby peer")
	}
	reader := bufio.NewScanner(out)
	reader.Buffer(make([]byte, 8192), 1<<20)
	return &rubyBridge{cmd: cmd, cancel: cancel, in: in, writer: json.NewEncoder(in), reader: reader}
}

func (r *rubyBridge) close() {
	defer r.cancel()
	_ = r.in.Close()
	if r.cmd.Wait() != nil {
		log.Fatal("Ruby peer did not close successfully")
	}
}

func (r *rubyBridge) respond(input message, client *http.Client) message {
	if r.writer.Encode(input) != nil {
		log.Fatal("failed to send synthetic message")
	}
	for i := 0; i < 24 && r.reader.Scan(); i++ {
		var output message
		if json.Unmarshal(r.reader.Bytes(), &output) != nil {
			log.Fatal("malformed synthetic message")
		}
		switch output.Operation {
		case "request":
			if r.writer.Encode(serve(output, client)) != nil {
				log.Fatal("failed to deliver synthetic response")
			}
		case "result":
			return output
		default:
			log.Fatal("unexpected operation from Ruby peer")
		}
	}
	log.Fatal("Ruby peer response unavailable")
	return message{}
}

func collapse(fields http.Header) map[string]string {
	result := make(map[string]string, len(fields))
	for name, values := range fields {
		if len(values) != 1 {
			log.Fatal("synthetic bridge requires singleton fields")
		}
		result[name] = values[0]
	}
	return result
}

func serve(input message, client *http.Client) message {
	req := must(http.NewRequest(input.Method, input.URL, bytes.NewReader(input.Body)))
	for name, value := range input.Headers {
		req.Header.Set(name, value)
	}
	res, err := client.Do(req)
	if err != nil {
		log.Fatal("logical transport rejected a synthetic request")
	}
	defer res.Body.Close()
	body := must(io.ReadAll(io.LimitReader(res.Body, (1<<18)+1)))
	if len(body) > 1<<18 {
		log.Fatal("oversize logical response")
	}
	return message{Operation: "response", URL: input.URL, Status: res.StatusCode, Headers: collapse(res.Header), Body: body}
}
