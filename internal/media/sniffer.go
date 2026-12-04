package media

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"mime"
	"strings"
	"unicode/utf8"
)

// Canonical media kinds.
const (
	KindImage    = "image"
	KindAudio    = "audio"
	KindVideo    = "video"
	KindDocument = "document"

	// Image decompression-bomb safety bounds enforced across all decoded image headers.
	MaxImageDimension = 32768
	MaxImagePixels    = 100_000_000 // 100 megapixels
)

// SniffResult describes the verified media metadata extracted from magic bytes.
type SniffResult struct {
	Kind      string
	MIMEType  string
	Extension string
	Width     int
	Height    int
}

type allowedMIMEMeta struct {
	kind string
	ext  string
}

var allowedMIMETypes = map[string]allowedMIMEMeta{
	"image/jpeg":      {kind: KindImage, ext: ".jpg"},
	"image/png":       {kind: KindImage, ext: ".png"},
	"image/gif":       {kind: KindImage, ext: ".gif"},
	"image/webp":      {kind: KindImage, ext: ".webp"},
	"image/avif":      {kind: KindImage, ext: ".avif"},
	"audio/mpeg":      {kind: KindAudio, ext: ".mp3"},
	"audio/ogg":       {kind: KindAudio, ext: ".ogg"},
	"audio/wav":       {kind: KindAudio, ext: ".wav"},
	"audio/mp4":       {kind: KindAudio, ext: ".m4a"},
	"audio/webm":      {kind: KindAudio, ext: ".webm"},
	"video/mp4":       {kind: KindVideo, ext: ".mp4"},
	"video/webm":      {kind: KindVideo, ext: ".webm"},
	"application/pdf": {kind: KindDocument, ext: ".pdf"},
	"text/csv":        {kind: KindDocument, ext: ".csv"},
	"text/plain":      {kind: KindDocument, ext: ".txt"},
}

var mimeAliases = map[string]string{
	"image/jpg":       "image/jpeg",
	"audio/mp3":       "audio/mpeg",
	"audio/x-mpeg":    "audio/mpeg",
	"audio/x-wav":     "audio/wav",
	"audio/wave":      "audio/wav",
	"audio/vnd.wave":  "audio/wav",
	"audio/x-m4a":     "audio/mp4",
	"application/ogg": "audio/ogg",
}

// NormalizeMIME parses and canonicalizes a MIME content-type header value.
func NormalizeMIME(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		if idx := strings.IndexByte(raw, ';'); idx >= 0 {
			raw = raw[:idx]
		}
		mediaType = strings.ToLower(strings.TrimSpace(raw))
	} else {
		mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	}
	if canonical, ok := mimeAliases[mediaType]; ok {
		return canonical
	}
	return mediaType
}

// LookupAllowedMIME validates a declared MIME type for upload intents and returns
// its canonical kind, MIME type, and file extension.
func LookupAllowedMIME(raw string) (kind, canonicalMIME, ext string, ok bool) {
	norm := NormalizeMIME(raw)
	meta, exists := allowedMIMETypes[norm]
	if !exists {
		return "", "", "", false
	}
	return meta.kind, norm, meta.ext, true
}

func isGenericDeclaredMIME(norm string) bool {
	return norm == "" || norm == "application/octet-stream" || norm == "binary/octet-stream"
}

func validateImageDimensions(w, h int) error {
	if w <= 0 || h <= 0 {
		return fmt.Errorf("%w: invalid zero or negative image dimensions", ErrUnsupportedMediaType)
	}
	if w > MaxImageDimension || h > MaxImageDimension {
		return fmt.Errorf("%w: image dimensions %dx%d exceed maximum dimension %d", ErrUnsupportedMediaType, w, h, MaxImageDimension)
	}
	if int64(w)*int64(h) > MaxImagePixels {
		return fmt.Errorf("%w: image pixel count %dx%d exceeds maximum %d pixels", ErrUnsupportedMediaType, w, h, MaxImagePixels)
	}
	return nil
}

// Sniff inspects magic bytes (and extracts pure-Go image dimensions) without
// trusting declaredContentType or filenames. Binary format detection runs BEFORE HTML/SVG
// scanning to avoid false positives on EXIF/XMP metadata or PDF text, while executables,
// scripts, SVG, HTML, and unsafe text payloads are strictly rejected.
func Sniff(header []byte, declaredContentType string) (*SniffResult, error) {
	if len(header) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrUnsupportedMediaType)
	}

	declared := NormalizeMIME(declaredContentType)

	// 1. Explicitly reject unambiguous executable binaries and shebang scripts.
	if isNonMZExecutableOrScript(header) {
		return nil, fmt.Errorf("%w: executable or script payload rejected", ErrUnsupportedMediaType)
	}

	// 2. Sniff supported binary formats by magic bytes BEFORE HTML/SVG text scanning
	// so valid JPEGs/PNGs with EXIF/XMP XML or PDFs mentioning HTML tags never false-positive.
	var res *SniffResult

	switch {
	// Images
	case len(header) >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF:
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(header))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
			return nil, fmt.Errorf("%w: corrupt or truncated JPEG header", ErrUnsupportedMediaType)
		}
		if err := validateImageDimensions(cfg.Width, cfg.Height); err != nil {
			return nil, err
		}
		res = &SniffResult{Kind: KindImage, MIMEType: "image/jpeg", Extension: ".jpg", Width: cfg.Width, Height: cfg.Height}

	case len(header) >= 8 && bytes.Equal(header[:8], []byte{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}):
		cfg, err := png.DecodeConfig(bytes.NewReader(header))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
			return nil, fmt.Errorf("%w: corrupt or truncated PNG header", ErrUnsupportedMediaType)
		}
		if err := validateImageDimensions(cfg.Width, cfg.Height); err != nil {
			return nil, err
		}
		res = &SniffResult{Kind: KindImage, MIMEType: "image/png", Extension: ".png", Width: cfg.Width, Height: cfg.Height}

	case len(header) >= 6 && (bytes.HasPrefix(header, []byte("GIF87a")) || bytes.HasPrefix(header, []byte("GIF89a"))):
		cfg, err := gif.DecodeConfig(bytes.NewReader(header))
		if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
			return nil, fmt.Errorf("%w: corrupt or truncated GIF header", ErrUnsupportedMediaType)
		}
		if err := validateImageDimensions(cfg.Width, cfg.Height); err != nil {
			return nil, err
		}
		res = &SniffResult{Kind: KindImage, MIMEType: "image/gif", Extension: ".gif", Width: cfg.Width, Height: cfg.Height}

	case len(header) >= 12 && bytes.Equal(header[:4], []byte("RIFF")) && bytes.Equal(header[8:12], []byte("WEBP")):
		w, h, ok := decodeWebPDimensions(header)
		if !ok || w <= 0 || h <= 0 {
			return nil, fmt.Errorf("%w: corrupt or truncated WebP header", ErrUnsupportedMediaType)
		}
		if err := validateImageDimensions(w, h); err != nil {
			return nil, err
		}
		res = &SniffResult{Kind: KindImage, MIMEType: "image/webp", Extension: ".webp", Width: w, Height: h}

	// ISO-BMFF container (AVIF, M4A audio, MP4 video)
	case len(header) >= 12 && bytes.Equal(header[4:8], []byte("ftyp")):
		var err error
		res, err = sniffISOBMFF(header, declared)
		if err != nil {
			return nil, err
		}

	// Audio
	case isValidID3Header(header):
		res = &SniffResult{Kind: KindAudio, MIMEType: "audio/mpeg", Extension: ".mp3"}

	case isMPEGFrameSync(header):
		res = &SniffResult{Kind: KindAudio, MIMEType: "audio/mpeg", Extension: ".mp3"}

	case len(header) >= 4 && bytes.Equal(header[:4], []byte("OggS")):
		res = &SniffResult{Kind: KindAudio, MIMEType: "audio/ogg", Extension: ".ogg"}

	case len(header) >= 12 && bytes.Equal(header[:4], []byte("RIFF")) && bytes.Equal(header[8:12], []byte("WAVE")):
		res = &SniffResult{Kind: KindAudio, MIMEType: "audio/wav", Extension: ".wav"}

	// EBML container strictly verified as WebM (DocType == "webm")
	case isWebMEBML(header):
		if declared == "audio/webm" {
			res = &SniffResult{Kind: KindAudio, MIMEType: "audio/webm", Extension: ".webm"}
		} else {
			res = &SniffResult{Kind: KindVideo, MIMEType: "video/webm", Extension: ".webm"}
		}

	// Documents
	case len(header) >= 5 && bytes.Equal(header[:5], []byte("%PDF-")):
		res = &SniffResult{Kind: KindDocument, MIMEType: "application/pdf", Extension: ".pdf"}
	}

	if res != nil {
		// Enforce declared Content-Type agreement when non-generic.
		if !isGenericDeclaredMIME(declared) && declared != res.MIMEType {
			return nil, fmt.Errorf("%w: declared %q does not match sniffed %q", ErrContentMismatch, declared, res.MIMEType)
		}
		return res, nil
	}

	// 3. Reject SVG and HTML payloads (scanning the entire provided buffer to defeat >4 KiB polyglots).
	if isSVGPayload(header) {
		return nil, fmt.Errorf("%w: SVG payload rejected", ErrUnsupportedMediaType)
	}
	if isHTMLPayload(header) {
		if !isGenericDeclaredMIME(declared) &&
			declared != "text/html" &&
			declared != "application/xhtml+xml" &&
			declared != "text/plain" &&
			declared != "text/csv" {
			return nil, fmt.Errorf("%w: declared %q but content is HTML/script", ErrContentMismatch, declared)
		}
		return nil, fmt.Errorf("%w: HTML/script payload rejected", ErrUnsupportedMediaType)
	}

	// 4. Plain text / CSV (ONLY when explicitly declared as text/plain or text/csv).
	// Checked before PE "MZ" prefix so legitimate UTF-8 text/CSV starting with "MZ" is accepted
	// while binary PE executables (containing NUL/control bytes or non-text declarations) are rejected.
	if (declared == "text/plain" || declared == "text/csv") && isSafeUTF8Text(header, true) {
		ext := ".txt"
		if declared == "text/csv" {
			ext = ".csv"
		}
		return &SniffResult{Kind: KindDocument, MIMEType: declared, Extension: ext}, nil
	}

	// Reject PE/DOS executables (MZ).
	if len(header) >= 2 && header[0] == 'M' && header[1] == 'Z' {
		return nil, fmt.Errorf("%w: executable or script payload rejected", ErrUnsupportedMediaType)
	}

	return nil, fmt.Errorf("%w: unrecognized file signature", ErrUnsupportedMediaType)
}

// SniffJPEGStream decodes dimensions from a JPEG stream whose EXIF/ICC/gain-map metadata
// pushed the SOF marker past the initial ReadHead buffer.
func SniffJPEGStream(r io.Reader, declaredContentType string) (*SniffResult, error) {
	declared := NormalizeMIME(declaredContentType)
	cfg, err := jpeg.DecodeConfig(r)
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, fmt.Errorf("%w: corrupt or truncated JPEG header", ErrUnsupportedMediaType)
	}
	if err := validateImageDimensions(cfg.Width, cfg.Height); err != nil {
		return nil, err
	}
	res := &SniffResult{Kind: KindImage, MIMEType: "image/jpeg", Extension: ".jpg", Width: cfg.Width, Height: cfg.Height}
	if !isGenericDeclaredMIME(declared) && declared != res.MIMEType {
		return nil, fmt.Errorf("%w: declared %q does not match sniffed %q", ErrContentMismatch, declared, res.MIMEType)
	}
	return res, nil
}

// ValidateSafeUTF8TextStream streams an entire text/plain or text/csv object in bounded chunks
// with overlap carry-over so HTML/SVG/script/event-handler payloads or NUL/invalid UTF-8 bytes
// placed past the initial ReadHead window cannot bypass validation.
func ValidateSafeUTF8TextStream(r io.Reader) error {
	const (
		chunkSize   = 64 * 1024
		overlapSize = 256
	)
	buf := make([]byte, chunkSize)
	bom := []byte{0xEF, 0xBB, 0xBF}
	var (
		utf8Carry []byte
		scanTail  []byte
		bomBuf    []byte
		bomDone   bool
		total     int64
	)

	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			chunk := buf[:n]
			if !bomDone {
				if len(bomBuf) > 0 {
					combinedBOM := make([]byte, len(bomBuf)+len(chunk))
					copy(combinedBOM, bomBuf)
					copy(combinedBOM[len(bomBuf):], chunk)
					bomBuf = bomBuf[:0]
					chunk = combinedBOM
				}
				if len(chunk) < len(bom) && bytes.HasPrefix(bom, chunk) {
					bomBuf = append(bomBuf[:0], chunk...)
					if err == io.EOF {
						break
					}
					if err != nil {
						return err
					}
					continue
				}
				chunk = bytes.TrimPrefix(chunk, bom)
				bomDone = true
			}

			// Combine any partial multi-byte UTF-8 carryover from previous chunk.
			combined := chunk
			if len(utf8Carry) > 0 {
				combined = make([]byte, len(utf8Carry)+len(chunk))
				copy(combined, utf8Carry)
				copy(combined[len(utf8Carry):], chunk)
				utf8Carry = utf8Carry[:0]
			}

			// Reject NUL and disallowed binary control characters.
			if hasUnsafeTextControlByte(combined) {
				return fmt.Errorf("%w: binary control bytes in text payload rejected", ErrUnsupportedMediaType)
			}

			// Validate UTF-8, holding at most 3 trailing incomplete-rune bytes for the next read.
			validSlice := combined
			if !utf8.Valid(validSlice) {
				held := false
				for trim := 1; trim <= 3 && len(validSlice) >= trim; trim++ {
					prefix := validSlice[:len(validSlice)-trim]
					rem := validSlice[len(validSlice)-trim:]
					if utf8.Valid(prefix) && !utf8.FullRune(rem) {
						utf8Carry = append(utf8Carry[:0], rem...)
						validSlice = prefix
						held = true
						break
					}
				}
				if !held {
					return fmt.Errorf("%w: invalid UTF-8 sequence in text payload", ErrUnsupportedMediaType)
				}
			}

			// Scan combined overlap + current chunk for forbidden HTML/SVG/script/event patterns.
			window := validSlice
			if len(scanTail) > 0 {
				window = make([]byte, len(scanTail)+len(validSlice))
				copy(window, scanTail)
				copy(window[len(scanTail):], validSlice)
			}
			if containsForbiddenTextMarkup(window) {
				return fmt.Errorf("%w: unsafe HTML/SVG/script content in text payload rejected", ErrUnsupportedMediaType)
			}
			if len(window) > overlapSize {
				scanTail = append(scanTail[:0], window[len(window)-overlapSize:]...)
			} else {
				scanTail = append(scanTail[:0], window...)
			}
		}

		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}

	if total == 0 {
		return fmt.Errorf("%w: empty payload", ErrUnsupportedMediaType)
	}
	if len(bomBuf) > 0 || len(utf8Carry) > 0 {
		return fmt.Errorf("%w: truncated UTF-8 sequence in text payload", ErrUnsupportedMediaType)
	}
	return nil
}

func isNonMZExecutableOrScript(b []byte) bool {
	// ELF binary (\x7fELF)
	if len(b) >= 4 && b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F' {
		return true
	}
	// Mach-O / Fat Mach-O binaries
	if len(b) >= 4 {
		sig := binary.BigEndian.Uint32(b[:4])
		switch sig {
		case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA:
			return true
		}
	}
	// Unix shebang script (#!)
	if len(b) >= 2 && b[0] == '#' && b[1] == '!' {
		return true
	}
	return false
}

func trimLeadingBOMAndSpace(b []byte) []byte {
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	return bytes.TrimLeft(b, " \t\r\n\f")
}

func isSVGPayload(b []byte) bool {
	trimmed := bytes.ToLower(trimLeadingBOMAndSpace(b))
	if bytes.HasPrefix(trimmed, []byte("<svg")) {
		return true
	}
	if bytes.HasPrefix(trimmed, []byte("<?xml")) && bytes.Contains(trimmed, []byte("<svg")) {
		return true
	}
	return false
}

func isHTMLPayload(b []byte) bool {
	trimmed := bytes.ToLower(trimLeadingBOMAndSpace(b))
	prefixes := [][]byte{
		[]byte("<!doctype html"),
		[]byte("<!doctype "),
		[]byte("<html"),
		[]byte("<script"),
		[]byte("<head"),
		[]byte("<body"),
		[]byte("<iframe"),
	}
	for _, p := range prefixes {
		if bytes.HasPrefix(trimmed, p) {
			return true
		}
	}
	// Strip NUL bytes so NUL padding / UTF-16LE tricks cannot bypass embedded HTML/SVG/script detection.
	noNul := bytes.ReplaceAll(trimmed, []byte{0}, nil)
	if bytes.Contains(noNul, []byte("<script")) ||
		bytes.Contains(noNul, []byte("<html")) ||
		bytes.Contains(noNul, []byte("<!doctype")) ||
		bytes.Contains(noNul, []byte("<svg")) {
		return true
	}
	return false
}

func isValidID3Header(b []byte) bool {
	if len(b) < 3 || !bytes.Equal(b[:3], []byte("ID3")) {
		return false
	}
	if len(b) >= 10 {
		// ID3v2 major/minor versions are never 0xFF; synchsafe size bytes must have MSB=0.
		if b[3] == 0xFF || b[4] == 0xFF {
			return false
		}
		if (b[6]&0x80) != 0 || (b[7]&0x80) != 0 || (b[8]&0x80) != 0 || (b[9]&0x80) != 0 {
			return false
		}
	}
	return true
}

func isMPEGFrameSync(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] != 0xFF || (b[1]&0xE0) != 0xE0 {
		return false
	}
	version := (b[1] >> 3) & 0x03
	layer := (b[1] >> 1) & 0x03
	bitrateIdx := (b[2] >> 4) & 0x0F
	sampleRateIdx := (b[2] >> 2) & 0x03
	if version == 0x01 || layer == 0x00 || bitrateIdx == 0x0F || sampleRateIdx == 0x03 {
		return false
	}
	return true
}

// isWebMEBML verifies the EBML header signature (0x1A45DFA3) AND confirms that
// the EBML DocType element (ID 0x4282) explicitly declares "webm" (rejecting MKV/arbitrary EBML).
func isWebMEBML(b []byte) bool {
	if len(b) < 12 || !bytes.Equal(b[:4], []byte{0x1A, 0x45, 0xDF, 0xA3}) {
		return false
	}
	// Parse EBML header element size (VINT) starting at offset 4.
	hdrSize, nBytes, ok := readEBMLVINT(b[4:], true)
	if !ok {
		return false
	}
	pos := 4 + nBytes
	end := len(b)
	if avail := end - pos; avail > 0 && hdrSize > 0 && hdrSize < uint64(avail) { //nolint:gosec // avail > 0 checked above
		end = pos + int(hdrSize) //nolint:gosec // hdrSize < avail <= len(b) fits in int
	}
	if end > 4096 {
		end = 4096
	}
	for pos < end {
		elemID, idLen, ok := readEBMLVINT(b[pos:end], false)
		if !ok || idLen == 0 {
			return false
		}
		pos += idLen
		if pos >= end {
			return false
		}
		elemSize, sizeLen, ok := readEBMLVINT(b[pos:end], true)
		if !ok || sizeLen == 0 {
			return false
		}
		pos += sizeLen
		avail := end - pos
		if avail < 0 || elemSize > uint64(avail) { //nolint:gosec // avail >= 0 checked above
			return false
		}
		elemLen := int(elemSize) //nolint:gosec // elemSize <= end-pos <= 4096 fits in int
		val := b[pos : pos+elemLen]
		// EBML DocType element ID is 0x4282.
		if elemID == 0x4282 {
			return bytes.Equal(bytes.TrimRight(val, "\x00"), []byte("webm"))
		}
		pos += elemLen
	}
	return false
}

func readEBMLVINT(b []byte, maskMarker bool) (uint64, int, bool) {
	if len(b) == 0 || b[0] == 0 {
		return 0, 0, false
	}
	first := b[0]
	length := 1
	mask := byte(0x80)
	for (first & mask) == 0 {
		mask >>= 1
		length++
		if length > 8 {
			return 0, 0, false
		}
	}
	if len(b) < length {
		return 0, 0, false
	}
	var val uint64
	if maskMarker {
		val = uint64(first &^ mask)
	} else {
		val = uint64(first)
	}
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length, true
}

func sniffISOBMFF(b []byte, declared string) (*SniffResult, error) {
	if len(b) < 12 || !bytes.Equal(b[4:8], []byte("ftyp")) {
		return nil, nil
	}
	rawSize := uint64(binary.BigEndian.Uint32(b[:4]))
	boxSize := len(b)
	if rawSize >= 12 && rawSize <= uint64(len(b)) {
		boxSize = int(rawSize) //nolint:gosec // rawSize <= len(b) fits in int
	}

	major := string(b[8:12])
	brands := make([]string, 0, 8)
	brands = append(brands, major)
	for off := 16; off+4 <= boxSize; off += 4 {
		brands = append(brands, string(b[off:off+4]))
	}

	hasBrand := func(targets ...string) bool {
		for _, br := range brands {
			for _, t := range targets {
				if br == t {
					return true
				}
			}
		}
		return false
	}

	// AVIF image (extract pure-Go ispe box dimensions when present in header)
	if hasBrand("avif", "avis") {
		w, h, hasDims, err := decodeAVIFDimensions(b)
		if err != nil {
			return nil, err
		}
		if hasDims {
			if err := validateImageDimensions(w, h); err != nil {
				return nil, err
			}
		}
		return &SniffResult{Kind: KindImage, MIMEType: "image/avif", Extension: ".avif", Width: w, Height: h}, nil
	}

	// M4A audio (major brand M4A , or M4A  compatible when declared audio/mp4)
	if major == "M4A " || (declared == "audio/mp4" && hasBrand("M4A ", "isom", "mp42")) {
		return &SniffResult{Kind: KindAudio, MIMEType: "audio/mp4", Extension: ".m4a"}, nil
	}

	// MP4 video
	if hasBrand("isom", "mp41", "mp42", "avc1", "M4V ", "iso2", "mp71", "qt  ", "dash") {
		return &SniffResult{Kind: KindVideo, MIMEType: "video/mp4", Extension: ".mp4"}, nil
	}

	if hasBrand("M4A ") {
		return &SniffResult{Kind: KindAudio, MIMEType: "audio/mp4", Extension: ".m4a"}, nil
	}

	return nil, nil
}

// decodeAVIFDimensions walks ISO-BMFF boxes (meta -> iprp -> ipco -> ispe) in pure Go
// to extract image width & height without external dependencies or overflow risks.
// Every ispe box encountered is validated against zero-dimension and decompression-bomb caps.
func decodeAVIFDimensions(b []byte) (int, int, bool, error) {
	return findISPEInBoxes(b, 0)
}

func findISPEInBoxes(b []byte, depth int) (int, int, bool, error) {
	if depth > 6 {
		return 0, 0, false, nil
	}
	total := uint64(len(b))
	var (
		off        uint64
		bestW      int
		bestH      int
		foundValid bool
	)
	recordValid := func(w, h int) {
		if !foundValid || int64(w)*int64(h) > int64(bestW)*int64(bestH) {
			bestW, bestH = w, h
			foundValid = true
		}
	}
	for off+8 <= total {
		size32 := uint64(binary.BigEndian.Uint32(b[off : off+4]))
		boxType := string(b[off+4 : off+8])
		hdrLen := uint64(8)
		boxSize := size32
		if size32 == 1 {
			if off+16 > total {
				break
			}
			boxSize = binary.BigEndian.Uint64(b[off+8 : off+16])
			hdrLen = 16
		} else if size32 == 0 {
			boxSize = total - off
		}
		if boxSize < hdrLen {
			break
		}
		boxEnd := off + boxSize
		if boxEnd < off || boxEnd > total {
			boxEnd = total
		}
		payload := b[off+hdrLen : boxEnd]

		switch boxType {
		case "ispe":
			// FullBox: 4B version/flags + 4B width + 4B height
			if len(payload) < 12 {
				return 0, 0, false, fmt.Errorf("%w: truncated AVIF ispe box", ErrUnsupportedMediaType)
			}
			w := binary.BigEndian.Uint32(payload[4:8])
			h := binary.BigEndian.Uint32(payload[8:12])
			if w == 0 || h == 0 {
				return 0, 0, false, fmt.Errorf("%w: invalid zero AVIF dimensions", ErrUnsupportedMediaType)
			}
			if w > uint32(MaxImageDimension) || h > uint32(MaxImageDimension) {
				return 0, 0, false, validateImageDimensions(MaxImageDimension+1, MaxImageDimension+1)
			}
			if err := validateImageDimensions(int(w), int(h)); err != nil {
				return 0, 0, false, err
			}
			recordValid(int(w), int(h))
		case "meta":
			// meta is a FullBox (4 bytes version/flags before child boxes).
			if len(payload) > 4 {
				cw, ch, ok, err := findISPEInBoxes(payload[4:], depth+1)
				if err != nil {
					return 0, 0, false, err
				}
				if ok {
					recordValid(cw, ch)
				}
			}
		case "iprp", "ipco":
			cw, ch, ok, err := findISPEInBoxes(payload, depth+1)
			if err != nil {
				return 0, 0, false, err
			}
			if ok {
				recordValid(cw, ch)
			}
		}

		if boxEnd <= off {
			break
		}
		off = boxEnd
	}
	return bestW, bestH, foundValid, nil
}

func hasUnsafeTextControlByte(b []byte) bool {
	for _, c := range b {
		if c == 0x00 {
			return true
		}
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' {
			return true
		}
	}
	return false
}

func isSafeUTF8Text(b []byte, allowTruncatedTail bool) bool {
	if len(b) == 0 {
		return false
	}
	// Strip UTF-8 BOM if present.
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})

	// Reject NUL bytes and disallowed binary control characters.
	if hasUnsafeTextControlByte(b) {
		return false
	}

	// Validate UTF-8 (trimming up to 3 trailing bytes if header slice cut mid-UTF-8 rune).
	check := b
	if !utf8.Valid(check) {
		if !allowTruncatedTail {
			return false
		}
		valid := false
		for trim := 1; trim <= 3 && len(check) > trim; trim++ {
			prefix := check[:len(check)-trim]
			if utf8.Valid(prefix) && !utf8.FullRune(check[len(check)-trim:]) {
				valid = true
				break
			}
		}
		if !valid {
			return false
		}
	}

	return !containsForbiddenTextMarkup(b)
}

var forbiddenTextSubstrings = [][]byte{
	[]byte("<script"),
	[]byte("<html"),
	[]byte("<!doctype"),
	[]byte("<svg"),
	[]byte("<img"),
	[]byte("<iframe"),
	[]byte("<object"),
	[]byte("<embed"),
	[]byte("<details"),
	[]byte("<body"),
	[]byte("<meta"),
	[]byte("<style"),
	[]byte("<math"),
	[]byte("<video"),
	[]byte("<audio"),
	[]byte("<source"),
	[]byte("<input"),
	[]byte("<form"),
	[]byte("<link"),
	[]byte("<base"),
	[]byte("<template"),
	[]byte("<applet"),
	[]byte("<marquee"),
	[]byte("<textarea"),
	[]byte("<title"),
	[]byte("<xmp"),
	[]byte("<noscript"),
	[]byte("<a "),
	[]byte("<a\t"),
	[]byte("<a\n"),
	[]byte("<a\r"),
	[]byte("<a/"),
	[]byte("javascript:"),
	[]byte("vbscript:"),
	[]byte("data:text/html"),
	[]byte("data:image/svg"),
}

var domEventHandlers = map[string]struct{}{
	"onabort": {}, "onanimationend": {}, "onanimationiteration": {}, "onanimationstart": {},
	"onauxclick": {}, "onbeforeinput": {}, "onbeforetoggle": {}, "onbegin": {}, "onblur": {},
	"oncancel": {}, "oncanplay": {}, "onchange": {}, "onclick": {}, "onclose": {},
	"oncontextmenu": {}, "oncopy": {}, "oncut": {}, "ondblclick": {}, "ondrag": {},
	"ondrop": {}, "onend": {}, "onerror": {}, "onfocus": {}, "onfocusin": {}, "onfocusout": {},
	"onhashchange": {}, "oninput": {}, "oninvalid": {}, "onkeydown": {}, "onkeypress": {},
	"onkeyup": {}, "onload": {}, "onloadeddata": {}, "onloadedmetadata": {}, "onloadstart": {},
	"onmessage": {}, "onmousedown": {}, "onmouseenter": {}, "onmouseleave": {}, "onmousemove": {},
	"onmouseout": {}, "onmouseover": {}, "onmouseup": {}, "onpageshow": {}, "onpaste": {},
	"onplay": {}, "onpointerdown": {}, "onpointerenter": {}, "onpointerleave": {},
	"onpointermove": {}, "onpointerout": {}, "onpointerover": {}, "onpointerup": {},
	"onpopstate": {}, "onrepeat": {}, "onreset": {}, "onresize": {}, "onscroll": {},
	"onsearch": {}, "onselect": {}, "onshow": {}, "onsubmit": {}, "ontoggle": {},
	"ontouchstart": {}, "ontransitionend": {}, "onunload": {}, "onwheel": {},
}

func containsForbiddenTextMarkup(b []byte) bool {
	lower := bytes.ToLower(b)
	for _, f := range forbiddenTextSubstrings {
		if bytes.Contains(lower, f) {
			return true
		}
	}
	return containsDOMEventHandler(lower)
}

func isASCIIAlpha(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func containsDOMEventHandler(lower []byte) bool {
	n := len(lower)
	for i := 0; i+4 < n; i++ {
		if lower[i] != 'o' || lower[i+1] != 'n' {
			continue
		}
		if i > 0 && isASCIIAlphaNum(lower[i-1]) {
			continue
		}
		j := i + 2
		for j < n && isASCIIAlpha(lower[j]) && j-i <= 24 {
			j++
		}
		if j-i < 5 {
			continue
		}
		k := j
		for k < n && (lower[k] == ' ' || lower[k] == '\t' || lower[k] == '\r' || lower[k] == '\n') {
			k++
		}
		if k < n && lower[k] == '=' {
			if _, ok := domEventHandlers[string(lower[i:j])]; ok {
				return true
			}
		}
	}
	return false
}

// decodeWebPDimensions parses WebP VP8, VP8L, and VP8X headers in pure Go using
// uint64 bounds arithmetic to prevent 32-bit integer overflow panics.
func decodeWebPDimensions(b []byte) (int, int, bool) {
	if len(b) < 20 || !bytes.Equal(b[:4], []byte("RIFF")) || !bytes.Equal(b[8:12], []byte("WEBP")) {
		return 0, 0, false
	}

	total := uint64(len(b))
	var off uint64 = 12
	for off+8 <= total {
		chunkID := string(b[off : off+4])
		chunkSize := uint64(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		dataStart := off + 8
		if dataStart > total {
			break
		}
		dataEnd := dataStart + chunkSize
		if dataEnd < dataStart || dataEnd > total {
			dataEnd = total
		}
		chunk := b[dataStart:dataEnd]

		switch chunkID {
		case "VP8X":
			// Extended WebP: 4-byte flags, 24-bit LE (width-1), 24-bit LE (height-1)
			if len(chunk) >= 10 {
				w := int(chunk[4]) | int(chunk[5])<<8 | int(chunk[6])<<16
				h := int(chunk[7]) | int(chunk[8])<<8 | int(chunk[9])<<16
				return w + 1, h + 1, true
			}
		case "VP8L":
			// Lossless WebP: 1-byte signature 0x2F, 4-byte LE bitfield (14-bit w-1, 14-bit h-1)
			if len(chunk) >= 5 && chunk[0] == 0x2F {
				bits := binary.LittleEndian.Uint32(chunk[1:5])
				w := int(bits&0x3FFF) + 1
				h := int((bits>>14)&0x3FFF) + 1
				return w, h, true
			}
		case "VP8 ":
			// Lossy WebP: 3-byte frame tag, 3-byte start code 0x9D 0x01 0x2A, 16-bit LE w & h
			if len(chunk) >= 10 && chunk[3] == 0x9D && chunk[4] == 0x01 && chunk[5] == 0x2A {
				w := int(binary.LittleEndian.Uint16(chunk[6:8]) & 0x3FFF)
				h := int(binary.LittleEndian.Uint16(chunk[8:10]) & 0x3FFF)
				return w, h, true
			}
		}

		// RIFF chunks are padded to an even byte boundary.
		padded := chunkSize
		if padded%2 == 1 {
			padded++
		}
		next := dataStart + padded
		if next < dataStart || next <= off || next > total {
			break
		}
		off = next
	}

	return 0, 0, false
}
