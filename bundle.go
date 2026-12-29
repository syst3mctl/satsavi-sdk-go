package satsavi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// decodeBundle parses the decrypted contents of a secret bundle.
//
// Bundles are written as one JSON object, {"KEY": "value"}. Older versions of the
// admin panel wrote a list instead, [{"key": "KEY", "value": "value"}], and those
// bundles must stay readable. If a list repeats a key, the last value wins, as in
// a .env file.
func decodeBundle(plaintext []byte) (map[string]string, error) {
	data := map[string]string{}

	if !bytes.HasPrefix(bytes.TrimSpace(plaintext), []byte("[")) {
		if err := json.Unmarshal(plaintext, &data); err != nil {
			return nil, fmt.Errorf("failed to parse secret bundle: %w", err)
		}
		if data == nil { // the JSON value null
			return nil, errors.New("failed to parse secret bundle: no entries object")
		}
		return data, nil
	}

	var items []struct {
		Key   string  `json:"key"`
		Value *string `json:"value"`
	}
	if err := json.Unmarshal(plaintext, &items); err != nil {
		return nil, fmt.Errorf("failed to parse secret bundle: %w", err)
	}
	for i, item := range items {
		if item.Key == "" || item.Value == nil {
			return nil, fmt.Errorf("failed to parse secret bundle: entry %d has no key or value", i)
		}
		data[item.Key] = *item.Value
	}
	return data, nil
}
