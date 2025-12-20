package util

import (
    "io/ioutil"
    "os"
    "encoding/json"
    "fmt"
)

// ReadFile reads the entire contents of a file and returns it as a byte slice.
func ReadFile(filename string) ([]byte, error) {
    return ioutil.ReadFile(filename)
}

func UpdateJSONField(path, key, value string) error {
	// Read file
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s failed: %v", path, err)
	}

	// Parse JSON
	var data map[string]interface{}
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("parse %s failed: %v", path, err)
	}

	// Update only the specified key
	if _, exists := data[key]; !exists {
		return fmt.Errorf("key %q not found in %s", key, path)
	}
	data[key] = value

	// Write back
	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s failed: %v", path, err)
	}

	if err := os.WriteFile(path, out, 0644); err != nil {
		return fmt.Errorf("write %s failed: %v", path, err)
	}

	return nil
}