package obfuscation

import "errors"

var errCorkUnsupported = errors.New("obfuscation: tcp cork unsupported on this platform")
