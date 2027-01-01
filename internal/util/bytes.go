package util

import (
	"encoding/hex"
	"fmt"
	"regexp"
)

// BytesFromHexString removes any characters that are not hex values from s
// and then decodes the string to a byte slice.
func BytesFromHexString(s string) ([]byte, error) {
	b, err := hex.DecodeString(regexp.MustCompile("[^0-9a-fA-F]").ReplaceAllString(s, ""))
	if err != nil {
		return nil, fmt.Errorf("unable to decode string: %w", err)
	}

	return b, nil
}
