package media

import "errors"

var (
	// ErrUnsupportedMediaType indicates magic bytes are unsupported or belong to a forbidden executable/script/HTML/SVG type.
	ErrUnsupportedMediaType = errors.New("media: unsupported media type")
	// ErrContentMismatch indicates the declared Content-Type disagrees with the sniffed magic bytes.
	ErrContentMismatch = errors.New("media: declared content type does not match file bytes")
	// ErrMediaTooLarge indicates the media payload exceeds the configured byte limit.
	ErrMediaTooLarge = errors.New("media: payload exceeds maximum allowed size")
	// ErrSSRFBlocked indicates a URL or resolved IP was blocked by SSRF protections.
	ErrSSRFBlocked = errors.New("media: URL or target IP blocked by SSRF protection")
	// ErrTooManyRedirects indicates a URL exceeded the maximum redirect hop limit.
	ErrTooManyRedirects = errors.New("media: too many redirects")
	// ErrMediaUnreachable indicates a remote media URL could not be fetched.
	ErrMediaUnreachable = errors.New("media: remote URL unreachable")
	// ErrNotFound indicates a requested storage object does not exist.
	ErrNotFound = errors.New("media: object not found")
	// ErrInvalidKey indicates an invalid or unsafe storage key.
	ErrInvalidKey = errors.New("media: invalid storage key")
	// ErrPresignNotSupported indicates the storage driver does not generate external presigned URLs directly.
	ErrPresignNotSupported = errors.New("media: presigned PUT not supported by driver")
)
