# Educational Model of WPA2 Authentication and Key Generation

## I. Introduction / Background

### 1.1 Project Overview
The goal of this project is to simulate the WPA2 4-Way Handshake in a controlled, educational environment in order to demonstrate a clear understanding of the cryptographic processes behind key derivation and message integrity validation.

Rather than interacting with real wireless hardware, this project focuses on modeling how keys are derived and how authentication messages are protected during the WPA2-PSK handshake.

### 1.2 Problem Statement
Although WPA2 is a foundational wireless security protocol, its authentication and key management processes involve multiple cryptographic steps that are difficult to observe directly in standard learning environments. As a result, students often memorize terminology without fully understanding how the components interact during the handshake.

### 1.3 Proposed Solution
This project addresses the problem by implementing a demonstrative simulation of the WPA2 4-Way Handshake. It visualizes the flow from passphrase → PMK → PTK → MIC verification, allowing theoretical cryptographic concepts to be directly mapped to protocol behavior.

### 1.4 Motivation
During CCNA studies, wireless security concepts such as WPA2 keywords, handshake messages, and cryptographic keys can feel disconnected. This project was motivated by the need to bridge that gap through a hands-on simulation that ties those concepts together in a logical and observable way.

### 1.5 Related Cryptographic Concepts
- **SSID (Service Set Identifier):** Wi-Fi network name  
- **Passphrase:** The Wi-Fi password  
- **PMK (Pairwise Master Key):** Key derived from passphrase and SSID  
- **PSK (Pre-Shared Key):** Shared secret used for authentication  
- **PBKDF2:** Key derivation function used to generate PMK  
- **ASCII:** Character encoding used for the passphrase  
- **PTK (Pairwise Transient Key):** Session-specific key derived from PMK  
- **KCK (Key Confirmation Key):** Used to generate MICs  
- **KEK (Key Encryption Key):** Used to encrypt key material  
- **TK (Temporal Key):** Used for data encryption  
- **GTK (Group Temporal Key):** Used for broadcast/multicast traffic  
- **AES-CCMP:** Encryption and integrity algorithm used in WPA2  
- **4-Way Handshake:** Authentication and key agreement process  
- **MIC (Message Integrity Code):** Protects handshake messages  
- **Nonce (ANonce & SNonce):** Random values used in PTK derivation  
- **MAC Address:** Unique network interface identifier  
- **EAPOL:** Protocol carrying handshake messages  
- **RSN:** Robust Security Network information element  
- **PMKID:** Identifier for PMK, used in roaming optimizations  
- **AES:** Symmetric encryption algorithm  
- **CCMP:** Counter Mode with CBC-MAC Protocol  
- **CBC-MAC:** Integrity mechanism based on block ciphers  

---

## II. System Design / Architecture

This project is designed as a terminal-based simulation written in Go. It models the interaction between a Supplicant (client) and an Authenticator (access point), focusing on cryptographic key derivation rather than packet transmission.

High-level flow:
1. User provides SSID and passphrase
2. PMK is derived using PBKDF2
3. Nonces and MAC addresses are generated
4. PTK is derived from PMK, nonces, and MAC addresses
5. PTK is split into KCK, KEK, and TK
6. MIC is generated and validated for EAPOL messages
<img width="891" height="471" alt="4way" src="https://github.com/user-attachments/assets/bbebd5ae-5589-4b19-88a9-4c6c4e1d78ac" />

---

## III. Cryptography in the WPA2 4-Way Handshake

### Objective
To demonstrate how cryptographic primitives are applied during the WPA2 handshake to:
- Authenticate both parties
- Establish shared session keys
- Ensure message integrity
- Prevent replay and tampering attacks

The simulation highlights how nonces, MAC addresses, and derived keys work together to securely bind a client to an access point.

---

## IV. Usage Guide

### Installation

Clone the repository:
```bash
git clone https://github.com/roryvathana/Educational-Model-of-WPA2-Authentication-and-Key-Generation.git
go run ./cmd/wpa2cli
