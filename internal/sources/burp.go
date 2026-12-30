package sources

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/flysand-ZR-7/stealthsecret/internal/engine"
)

type burpPayload struct {
	Base64 bool   `xml:"base64,attr"`
	Data   string `xml:",chardata"`
}

type burpItem struct {
	URL      string      `xml:"url"`
	Method   string      `xml:"method"`
	Request  burpPayload `xml:"request"`
	Response burpPayload `xml:"response"`
}

// ParseBurpXML streams decoded requests and responses from a Burp Suite XML
// export file into out.
func ParseBurpXML(ctx context.Context, path string, out chan<- engine.Target) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return ParseBurpXMLReader(ctx, f, out)
}

// ParseBurpXMLReader streams decoded requests and responses from a Burp XML reader.
func ParseBurpXMLReader(ctx context.Context, r io.Reader, out chan<- engine.Target) error {
	dec := xml.NewDecoder(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("parse Burp XML: %w", err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "item") {
			continue
		}
		var item burpItem
		if err := dec.DecodeElement(&item, &se); err != nil {
			return fmt.Errorf("decode Burp <item>: %w", err)
		}

		label := strings.TrimSpace(item.URL)
		if label == "" {
			label = "unknown-url"
		}

		if reqBytes, ok := decodeBurpPayload(item.Request); ok && len(reqBytes) > 0 {
			select {
			case out <- engine.Target{Path: "burp:" + label + "#request", Data: reqBytes}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if resBytes, ok := decodeBurpPayload(item.Response); ok && len(resBytes) > 0 {
			select {
			case out <- engine.Target{Path: "burp:" + label + "#response", Data: resBytes}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func decodeBurpPayload(p burpPayload) ([]byte, bool) {
	raw := strings.TrimSpace(p.Data)
	if raw == "" {
		return nil, false
	}
	if !p.Base64 {
		return []byte(raw), true
	}
	// Strip embedded newlines/spaces from base64 XML blocks.
	cleaned := strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(raw)
	b, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "="))
		if err != nil {
			return nil, false
		}
	}
	return b, true
}
