package main

import (
	"encoding/json"
	"fmt"
	"os"
)

var keepKeys = map[string]bool{
	"SSID":    true,
	"PSK":     true,
	"AuthMAC": true,
	"SuppMAC": true,
}

// ResetJSONFiles resets all JSON fields except sensitive identifiers
func ResetJSONFiles(paths []string) error {
	for _, path := range paths {
		if err := resetJSONFile(path); err != nil {
			return err
		}
		fmt.Printf("Reset %s\n", path)
	}
	return nil
}

func resetJSONFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s failed: %v", path, err)
	}

	var data map[string]interface{}
	if err := json.Unmarshal(raw, &data); err != nil {
		return fmt.Errorf("parse %s failed: %v", path, err)
	}

	for key := range data {
		if !keepKeys[key] {
			data[key] = ""
		}
	}

	out, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s failed: %v", path, err)
	}

	if err := os.WriteFile(path, out, 0644); err != nil {
		return fmt.Errorf("write %s failed: %v", path, err)
	}

	return nil
}
