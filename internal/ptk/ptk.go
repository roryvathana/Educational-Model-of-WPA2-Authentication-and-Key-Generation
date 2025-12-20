package ptk

import (
    "crypto/hmac"
    "crypto/sha1"
    "bytes"
   
)

func DerivePTK(pmk, macAp, macClient, aNonce, sNonce []byte) []byte {
    label := []byte("Pairwise key expansion")

    // Sort MACs lexicographically
    var sortedMACs []byte
    if bytes.Compare(macAp, macClient) < 0 {
        sortedMACs = append(sortedMACs, macAp...)
        sortedMACs = append(sortedMACs, macClient...)
    } else {
        sortedMACs = append(sortedMACs, macClient...)
        sortedMACs = append(sortedMACs, macAp...)
    }

    // Sort nonces lexicographically
    var sortedNonces []byte
    if bytes.Compare(aNonce, sNonce) < 0 {
        sortedNonces = append(sortedNonces, aNonce...)
        sortedNonces = append(sortedNonces, sNonce...)
    } else {
        sortedNonces = append(sortedNonces, sNonce...)
        sortedNonces = append(sortedNonces, aNonce...)
    }

    data := append(sortedMACs, sortedNonces...)

    ptk := make([]byte, 64)
    var i byte = 0

    for idx := 0; idx < 4; idx++ {
        h := hmac.New(sha1.New, pmk)
        h.Write(label)
        h.Write([]byte{0x00})
        h.Write(data)
        h.Write([]byte{i})
        block := h.Sum(nil)
        copy(ptk[idx*20:], block)
        i++
    }

    return ptk
}


// CalculateMIC computes MIC and updates it in json/input.json
func CalculateMIC(kck, frame []byte, micOffset int) []byte {
	// Copy frame so we don’t modify original
	msg := make([]byte, len(frame))
	copy(msg, frame)

	// Zero MIC field
	for i := 0; i < 16; i++ {
		msg[micOffset+i] = 0
	}

	h := hmac.New(sha1.New, kck)
	h.Write(msg)
	return h.Sum(nil)[:16] // WPA2 MIC = first 16 bytes
}