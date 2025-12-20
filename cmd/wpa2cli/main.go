package main

import (
    "encoding/json"
    "fmt"
    "os"
    "time"
    "code/internal/pmk"
    "code/internal/ptk"
    "code/internal/util"
)



func main() {
    step1()
    step2()
}

func step1() {
    	err := ResetJSONFiles([]string{
		"json/input.json",
		"json/auth_input.json",
	})
	if err != nil {
		fmt.Println(err)
	}
    var new_pmk []byte
    var new_ptk []byte
    var input struct {
        SSID             string `json:"SSID"`
        PSK              string `json:"PSK"`
        AuthenticatorMAC string `json:"AuthMAC"`
        SupplicantMAC    string `json:"SuppMAC"`
        Anonce           string `json:"Anonce"`
        Snonce           string `json:"Snonce"`
        PMK             string `json:"PMK"`
        PTK         string `json:"PTK"`
        KCK         string `json:"KCK"`
        KEK         string `json:"KEK"`
        TK          string `json:"TK"`
        MIC         string `json:"MIC"`
    }

    data, err := os.ReadFile("json/auth_input.json")
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error reading file: %v\n", err)
        os.Exit(1)
    }

    err = json.Unmarshal(data, &input)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error parsing JSON: %v\n", err)
        os.Exit(1)
    }
    
    fmt.Println("Loading Data:")
    fmt.Println("===================================")
    fmt.Println("| Field                | Value     |")
    fmt.Println("===================================")
    printWithDelay(fmt.Sprintf("| SSID                | %s |\n", input.SSID))
    printWithDelay(fmt.Sprintf("| PSK                 | %s |\n", input.PSK))
    printWithDelay(fmt.Sprintf("| Authenticator MAC   | %s |\n", input.AuthenticatorMAC))
    printWithDelay(fmt.Sprintf("| Supplicant MAC      | %s |\n", input.SupplicantMAC))
    fmt.Printf("| Anonce              | %s |\n", input.Anonce)
    fmt.Printf("| Snonce              | %s |\n", input.Snonce)
    fmt.Println("===================================")

    fmt.Println("Press Enter to continue...")
    fmt.Scanln()
    // Generate Anonce and update JSON
    input.Anonce = fmt.Sprintf("%x", pmk.GenerateNonce())
    fmt.Printf("Generated Anonce: %s\n", input.Anonce)
    util.UpdateJSONField("json/auth_input.json", "ANONCE", input.Anonce)
    util.UpdateJSONField("json/input.json", "ANONCE", input.Anonce)


    fmt.Println("\nStep 1: Authenticator Side -> Supplicant Side")
    fmt.Println("\nAuthenticator side sending:")
    fmt.Println("===================================")
    fmt.Println("| Field                | Value     |")
    fmt.Println("===================================")
    printWithDelay(fmt.Sprintf("| SSID                | %s |\n", input.SSID))
    printWithDelay(fmt.Sprintf("| Anonce              | %s |\n", input.Anonce))
    printWithDelay(fmt.Sprintf("| Authenticator MAC      | %s |\n", input.AuthenticatorMAC))
    fmt.Println("===================================")

    fmt.Println("Press Enter to continue...")
    fmt.Scanln()
    fmt.Println("\nSupplicant side:")
    fmt.Println("Using SSID and PSK to derive PMK")
    printWithDelay("PMK = pbkdf2.Key(SSID, PSK)")
    printLoading(3 * time.Second)
    new_pmk = pmk.DerivePMK(input.PSK, input.SSID)
    //update PMK in JSON
    util.UpdateJSONField("json/input.json", "PMK", fmt.Sprintf("%x", new_pmk))

    printWithDelay(fmt.Sprintf("| PMK                | %x |\n", new_pmk))
    fmt.Println("PMK derived successfully.")
    fmt.Println("Press Enter to continue...")

    // Generate Snonce and Update in JSON
    input.Snonce = fmt.Sprintf("%x", pmk.GenerateNonce())
    fmt.Printf("Generated Snonce: %s\n", input.Snonce)
    util.UpdateJSONField("json/auth_input.json", "SNONCE", input.Snonce)
    util.UpdateJSONField("json/input.json", "SNONCE", input.Snonce)
    util.UpdateJSONField("json/auth_input.json", "PMK", fmt.Sprintf("%x", new_pmk))

    fmt.Scanln()
    fmt.Println("\nDeriving PTK using PMK, MACs, and Nonces")
    printWithDelay("PTK = PRF-X(PMK, \"Pairwise key expansion\", MACs || Nonces)")
    printLoading(3 * time.Second)
    new_ptk = ptk.DerivePTK(
        parseHex(input.PMK),
        parseHex(input.AuthenticatorMAC),
        parseHex(input.SupplicantMAC),
        parseHex(input.Anonce),
        parseHex(input.Snonce),
    )
    printWithDelay(fmt.Sprintf("| PTK                | %x |\n", new_ptk))
    fmt.Println("PTK derived successfully.")
    fmt.Println("Press Enter to continue...")
    fmt.Scanln()
    fmt.Println("\nSplitting PTK into keys:")
    fmt.Println("===================================")
    fmt.Println("| Field                | Value     |")
    fmt.Println("===================================")

    kck := new_ptk[:16]
    kek := new_ptk[16:32]
    tk := new_ptk[32:48]

    printWithDelay(fmt.Sprintf("| KCK                 | %x |\n", kck))
    printWithDelay(fmt.Sprintf("| KEK                 | %x |\n", kek))
    printWithDelay(fmt.Sprintf("| TK                  | %x |\n", tk))
    fmt.Println("===================================")
    fmt.Println("Keys derived successfully.")
    // Update KCK, KEK, TK, PTK in JSON
    util.UpdateJSONField("json/input.json", "KCK", fmt.Sprintf("%x", kck))
    util.UpdateJSONField("json/input.json", "KEK", fmt.Sprintf("%x", kek))
    util.UpdateJSONField("json/input.json", "TK", fmt.Sprintf("%x", tk))
    util.UpdateJSONField("json/input.json", "PTK", fmt.Sprintf("%x", new_ptk)) 

	fmt.Println("JSON updated with KCK, KEK, TK, PTK successfully")
    fmt.Println("Press Enter to continue...")
    fmt.Scanln()
    fmt.Println("\n Calulating MIC using KCK and EAPOL frame")
    printWithDelay("MIC = HMAC-SHA1-128(KCK, EAPOL frame)")
    printLoading(3 * time.Second)
    	// Read msg-2.bin
	msg2, err := os.ReadFile("internal/eapol/msg-2.bin")
	if err != nil {
		fmt.Printf("Failed to read msg-2.bin: %v\n", err)
		return
	}

    mic := ptk.CalculateMIC(kck,msg2,81)
    fmt.Printf("MIC = %x\n", mic)

    printWithDelay(fmt.Sprintf("| MIC                | %x |\n", mic))
    //update MIC in JSON
    util.UpdateJSONField("json/auth_input.json", "MIC", fmt.Sprintf("%x", mic))
    util.UpdateJSONField("json/input.json", "MIC", fmt.Sprintf("%x", mic))
    fmt.Println("MIC calculated successfully.")


}


func step2() {
    var input struct {
        SSID             string `json:"SSID"`
        PSK              string `json:"PSK"`
        AuthenticatorMAC string `json:"AuthMAC"`
        SupplicantMAC    string `json:"SuppMAC"`
        Anonce           string `json:"Anonce"`
        Snonce           string `json:"Snonce"`
        PMK              string `json:"PMK"`
        PTK              string `json:"PTK"`
        KCK              string `json:"KCK"`
        KEK              string `json:"KEK"`
        TK               string `json:"TK"`
        MIC              string `json:"MIC"`
    }

    data, err := os.ReadFile("json/auth_input.json")
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error reading file: %v\n", err)
        os.Exit(1)
    }

    err = json.Unmarshal(data, &input)
    if err != nil {
        fmt.Fprintf(os.Stderr, "Error parsing JSON: %v\n", err)
        os.Exit(1)
    }

    fmt.Println("\nStep 2: Supplicant Side -> Authenticator Side")
    fmt.Println("\nSupplicant sending Message 2:")
    fmt.Println("===================================")
    fmt.Println("| Field                | Value     |")
    fmt.Println("===================================")
    printWithDelay(fmt.Sprintf("| Snonce              | %s |\n", input.Snonce))
    printWithDelay(fmt.Sprintf("| Supplicant MAC      | %s |\n", input.SupplicantMAC))
    printWithDelay(fmt.Sprintf("| MIC                 | %s |\n", input.MIC))
    fmt.Println("===================================")
    fmt.Println("\nMessage 2 sent to Authenticator successfully.")

    // Receive message 2
    fmt.Println("Receiving Message 2 from Supplicant...")
    printLoading(2 * time.Second)

    // Using PMK, Authenticator MAC, Supplicant MAC, Anonce & Snonce to derive PTK
    fmt.Println("Using PMK, Authenticator MAC, Supplicant MAC, Anonce & Snonce to derive PTK")
    printWithDelay("PTK = DerivePTK(PMK, Authenticator MAC, Supplicant MAC, Anonce & Snonce)")
    printLoading(3 * time.Second)
    //var new_pmk []byte
    var new_ptk []byte
    new_ptk = ptk.DerivePTK(
        parseHex(input.PMK),
        parseHex(input.AuthenticatorMAC),
        parseHex(input.SupplicantMAC),
        parseHex(input.Anonce),
        parseHex(input.Snonce),
    )
    fmt.Printf("PTK derived successfully: %x\n", new_ptk)
    fmt.Println("Press Enter to continue...")
    fmt.Scanln()

    // Split PTK into KCK, KEK, TK
    fmt.Println("\nSplitting PTK into KCK, KEK, TK")
    printWithDelay("KCK = PTK[0:16], KEK = PTK[16:32], TK = PTK[32:48]")
    printLoading(2 * time.Second)

    kck := new_ptk[:16]
    kek := new_ptk[16:32]
    tk := new_ptk[32:48]

    printWithDelay(fmt.Sprintf("| KCK                 | %x |\n", kck))
    printWithDelay(fmt.Sprintf("| KEK                 | %x |\n", kek))
    printWithDelay(fmt.Sprintf("| TK                  | %x |\n", tk))
    fmt.Println("===================================")
    //write KCK, KEK, TK, PTK to JSON
    util.UpdateJSONField("json/auth_input.json", "KCK", fmt.Sprintf("%x", kck))
    util.UpdateJSONField("json/auth_input.json", "KEK", fmt.Sprintf("%x", kek))
    util.UpdateJSONField("json/auth_input.json", "TK", fmt.Sprintf("%x", tk))
    util.UpdateJSONField("json/auth_input.json", "PTK", fmt.Sprintf("%x", new_ptk))

    fmt.Println("Keys derived successfully.")

    fmt.Println("Press Enter to continue...")
    fmt.Scanln()

    // Calculate MIC using KCK and EAPOL frame
    fmt.Println("\nCalculating MIC using KCK and EAPOL frame")
    printWithDelay("MIC = HMAC-SHA1-128(KCK, EAPOL frame)")
    printLoading(3 * time.Second)
        // Read msg-2.bin
    msg2, err := os.ReadFile("internal/eapol/msg-2.bin")
    if err != nil {
        fmt.Printf("Failed to read msg-2.bin: %v\n", err)
        return
    }

    correct_mic := ptk.CalculateMIC(kck,msg2,81)
    fmt.Printf("MIC = %x\n", correct_mic)

    printWithDelay(fmt.Sprintf("| MIC                | %x |\n", correct_mic))
    fmt.Println("MIC calculated successfully.")

    //verify MIC
    fmt.Println("\nVerifying MIC...")
    printLoading(2 * time.Second)
    if fmt.Sprintf("%x", correct_mic) == input.MIC {
        fmt.Println("MIC verification successful. Supplicant is authenticated.")
    } else {
        fmt.Println("MIC verification failed. Supplicant authentication failed.")
    }
}


func parseHex(hexStr string) []byte {
    result := make([]byte, 0, len(hexStr)/2)
    for i := 0; i < len(hexStr); i += 2 {
        if i+1 < len(hexStr) {
            b := hexStr[i : i+2]
            var val byte
            fmt.Sscanf(b, "%x", &val)
            result = append(result, val)
        }
    }
    return result
}

func printLoading(duration time.Duration) {
    end := time.Now().Add(duration)
    for time.Now().Before(end) {
        fmt.Print(".")
        os.Stdout.Sync()
        time.Sleep(2000 * time.Millisecond)
    }
    fmt.Println()
}

func printWithDelay(value string) {
    for _, char := range value {
        fmt.Print(string(char))
        os.Stdout.Sync() // Ensure the character is printed immediately
        time.Sleep(1 * time.Millisecond) // Adjust the delay as needed
    }
    fmt.Println() // Move to the next line after printing the value
}