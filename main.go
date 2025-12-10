package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

type DNSHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

func encodeQName(domain string) []byte {
	parts := strings.Split(domain, ".")
	qName := []byte{}
	for _, part := range parts {
		qName = append(qName, byte(len(part)))
		qName = append(qName, []byte(part)...)
	}
	qName = append(qName, 0)
	return qName
}

func encodeQuestion(domain string) []byte {
	question := []byte{}

	qName := encodeQName(domain)
	qType := []byte{0, 1}
	qClass := []byte{0, 1}

	question = append(question, qName...)
	question = append(question, qType...)
	question = append(question, qClass...)

	return question
}

type RRHeader struct {
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
}

func main() {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	header := DNSHeader{
		QDCount: 1,
	}

	buf := new(bytes.Buffer)
	err = binary.Write(buf, binary.BigEndian, &header)
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	domain := os.Args[1]
	question := encodeQuestion(domain)
	buf.Write(question)

	n, err := conn.Write(buf.Bytes())
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	// fmt.Printf("%d bytes written\n", n)

	b := make([]byte, 1024)
	n, err = conn.Read(b)
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	// fmt.Printf("%d bytes read\n", n)
	// fmt.Println(b[:n])
	// fmt.Println(string(b[:n]))

	reader := bytes.NewReader(b[:n])
	responseHeader := &DNSHeader{}
	err = binary.Read(reader, binary.BigEndian, responseHeader)
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	// Read N bytes for the question given it also gets returned
	err = binary.Read(reader, binary.BigEndian, question)
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}

	for i := uint16(0); i < responseHeader.ANCount; i++ {
		b := make([]byte, 2)
		err = binary.Read(reader, binary.BigEndian, b)
		if err != nil {
			fmt.Println(err.Error())
			os.Exit(1)
		}
		// If using compression (first 2 bits are set)
		if b[0]&0b11000000 == 0b11000000 {
			// TODO: Handle domain pointers
			// fmt.Println("Using compression")
			// offset := b[2:]
			// fmt.Println(offset)
			// panic("Compression not implemented!")
		}

		var rr RRHeader
		binary.Read(reader, binary.BigEndian, &rr)

		// fmt.Printf("Type: %d\n", rr.Type)
		// fmt.Printf("Class: %d\n", rr.Class)
		// fmt.Printf("TTL: %d\n", rr.TTL)
		// fmt.Printf("RD Length: %d\n", rr.RDLength)

		rrData := make([]byte, rr.RDLength)
		binary.Read(reader, binary.BigEndian, rrData)
		fmt.Printf("%s %s %d\n", net.IP(rrData), getType(rr.Type), rr.TTL)

	}
}

func getType(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 3:
		return "MD"
	case 4:
		return "MF"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 7:
		return "MB"
	case 8:
		return "MG"
	case 9:
		return "MR"
	case 10:
		return "NULL"
	case 11:
		return "WKS"
	case 12:
		return "PTR"
	case 13:
		return "HINFO"
	case 14:
		return "MINFO"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	default:
		return "UNKNOWN"
	}
}
