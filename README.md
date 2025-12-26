# PDF Steganography

A simple and secure command-line tool implemented in Python for hiding encrypted files inside PDF documents. This tool uses the **Append-to-EOF** technique to embed data without breaking the PDF structure, ensuring the file remains valid and readable by standard PDF viewers.

## Features

- **Strong Encryption**: Uses **AES-256-CBC** with **PBKDF2** key derivation (SHA-256) to secure hidden data.
- **Steganography**: Hides data by appending it after the PDF's End-of-File marker (`%%EOF`).
- **Data Integrity**: Preserves the original PDF content and visual appearance.
- **Simple Usage**: Easy-to-use command-line interface for hiding and extracting data.
- **Cross-Platform**: Works on any system with Python 3 installed.

## Technical Details

The tool appends a structured binary blob to the end of the PDF file:
1.  **MAGIC (8 bytes)**: `PSTEGO01` - Signature to identify hidden content.
2.  **SALT (16 bytes)**: Random salt used for key derivation.
3.  **IV (16 bytes)**: Initialization Vector for AES-CBC encryption.
4.  **Encrypted Data**: The secret file content encrypted with AES-256.

## Prerequisites

- Python 3.6+
- `cryptography` library

## Installation

1.  Clone this repository:
    ```bash
    git clone https://github.com/yourusername/pdf-steganography.git
    cd pdf-steganography
    ```

2.  Install the required dependencies:
    ```bash
    pip install cryptography
    ```

## Usage

### Hiding Data

To hide a secret file inside a PDF:

```bash
python pdf_stego.py hide <original_pdf> <secret_file> -o <output_pdf>
```

**Example:**
```bash
python pdf_stego.py hide report.pdf password.txt -o report_secure.pdf
# You will be prompted to enter a password
```

### Extracting Data

To recover the hidden file from a PDF:

```bash
python pdf_stego.py extract <stego_pdf> -o <recovered_file>
```

**Example:**
```bash
python pdf_stego.py extract report_secure.pdf -o restored_password.txt
# You will be prompted to enter the password
```

## Disclaimer

This tool is for educational purposes only. The authors are not responsible for any misuse of this software.