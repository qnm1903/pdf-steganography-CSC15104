#!/usr/bin/env python3
"""
PDF Steganography - Phiên bản Đơn giản (Không SFS)
===================================================
Chương trình ẩn dữ liệu vào file PDF sử dụng phương pháp Append-to-EOF
với mã hóa AES-256-CBC đơn giản.

Tính năng:
- Mã hóa AES-256-CBC với PBKDF2 key derivation
- Không sử dụng cấu trúc SFS phức tạp
- Cấu trúc đơn giản: MAGIC + SALT + IV + Encrypted Data
"""

import os
import sys
import argparse
import secrets
from getpass import getpass

# Kiểm tra và import thư viện mã hóa
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("[!] Cảnh báo: Thư viện 'cryptography' chưa được cài đặt.")
    print("    Chạy: pip install cryptography")
    print("    Chương trình sẽ thoát.")
    sys.exit(1)

# ============================================================================
# CẤU HÌNH HẰNG SỐ
# ============================================================================

MAGIC = b'PSTEGO01'           # 8 bytes - Chữ ký nhận diện
AES_KEY_SIZE = 32             # 256 bits
AES_BLOCK_SIZE = 16           # 128 bits
IV_SIZE = 16                  # bytes
SALT_SIZE = 16                # bytes
PBKDF2_ITERATIONS = 100000    # Số vòng lặp PBKDF2

# Cấu trúc dữ liệu ẩn:
# MAGIC (8 bytes) + SALT (16 bytes) + IV (16 bytes) + Encrypted Data (variable)

# ============================================================================
# HÀM MÃ HÓA / GIẢI MÃ
# ============================================================================

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Dẫn xuất khóa AES-256 từ mật khẩu sử dụng PBKDF2.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))


def encrypt_data(plaintext: bytes, password: str) -> tuple:
    """
    Mã hóa dữ liệu bằng AES-256-CBC.
    
    Returns:
        Tuple (ciphertext, salt, iv)
    """
    # Sinh salt và IV ngẫu nhiên
    salt = secrets.token_bytes(SALT_SIZE)
    iv = secrets.token_bytes(IV_SIZE)
    
    # Dẫn xuất khóa
    key = derive_key(password, salt)
    
    # Padding dữ liệu theo PKCS7
    padder = padding.PKCS7(AES_BLOCK_SIZE * 8).padder()
    padded_data = padder.update(plaintext) + padder.finalize()
    
    # Mã hóa
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    
    return ciphertext, salt, iv


def decrypt_data(ciphertext: bytes, password: str, salt: bytes, iv: bytes) -> bytes:
    """
    Giải mã dữ liệu bằng AES-256-CBC.
    """
    # Dẫn xuất khóa
    key = derive_key(password, salt)
    
    # Giải mã
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # Unpad dữ liệu
    unpadder = padding.PKCS7(AES_BLOCK_SIZE * 8).unpadder()
    plaintext = unpadder.update(padded_data) + unpadder.finalize()
    
    return plaintext

# ============================================================================
# HÀM XỬ LÝ PDF
# ============================================================================

def find_eof_position(pdf_content: bytes) -> int:
    """
    Tìm vị trí kết thúc của %%EOF cuối cùng trong PDF.
    """
    eof_marker = b'%%EOF'
    pos = pdf_content.rfind(eof_marker)
    
    if pos == -1:
        raise ValueError("Không tìm thấy marker %%EOF trong file PDF")
    
    end_pos = pos + len(eof_marker)
    
    # Kiểm tra nếu có newline sau %%EOF
    if end_pos < len(pdf_content):
        if pdf_content[end_pos:end_pos+1] == b'\n':
            end_pos += 1
        elif pdf_content[end_pos:end_pos+2] == b'\r\n':
            end_pos += 2
    
    return end_pos


def find_hidden_data_position(content: bytes) -> int:
    """
    Quét ngược để tìm vị trí MAGIC của dữ liệu ẩn trong file.
    
    Returns:
        Vị trí bắt đầu của dữ liệu ẩn, hoặc -1 nếu không tìm thấy
    """
    pos = content.rfind(MAGIC)
    return pos

# ============================================================================
# CHỨC NĂNG CHÍNH
# ============================================================================

def hide_data(pdf_path: str, secret_path: str, output_path: str, password: str):
    """
    Ẩn file vào PDF với cấu trúc đơn giản.
    """
    if not os.path.exists(pdf_path):
        print(f"[!] Lỗi: Không tìm thấy file PDF '{pdf_path}'")
        return False
    if not os.path.exists(secret_path):
        print(f"[!] Lỗi: Không tìm thấy file bí mật '{secret_path}'")
        return False
    
    try:
        # Đọc file PDF gốc
        with open(pdf_path, 'rb') as f:
            pdf_content = f.read()
        
        # Đọc file bí mật
        with open(secret_path, 'rb') as f:
            secret_content = f.read()
        
        # Tìm vị trí %%EOF
        eof_pos = find_eof_position(pdf_content)
        pdf_valid_content = pdf_content[:eof_pos]
        
        print(f"[*] Đang xử lý...")
        print(f"    - File PDF: {len(pdf_valid_content)} bytes")
        print(f"    - File bí mật: {len(secret_content)} bytes")
        
        # Mã hóa dữ liệu bí mật
        print(f"[*] Đang mã hóa dữ liệu (AES-256-CBC)...")
        ciphertext, salt, iv = encrypt_data(secret_content, password)
        print(f"    - Kích thước sau mã hóa: {len(ciphertext)} bytes")
        
        # Đóng gói dữ liệu ẩn: MAGIC + SALT + IV + Ciphertext
        hidden_blob = MAGIC + salt + iv + ciphertext
        
        print(f"[*] Cấu trúc dữ liệu ẩn:")
        print(f"    - MAGIC: {len(MAGIC)} bytes")
        print(f"    - SALT: {SALT_SIZE} bytes")
        print(f"    - IV: {IV_SIZE} bytes")
        print(f"    - Encrypted Data: {len(ciphertext)} bytes")
        print(f"    - Tổng: {len(hidden_blob)} bytes")
        
        # Ghi file đầu ra
        with open(output_path, 'wb') as f:
            f.write(pdf_valid_content)
            f.write(hidden_blob)
        
        print(f"\n[+] THÀNH CÔNG!")
        print(f"    - File đầu ra: '{output_path}'")
        print(f"    - Kích thước gốc PDF: {len(pdf_valid_content)} bytes")
        print(f"    - Kích thước mới: {len(pdf_valid_content) + len(hidden_blob)} bytes")
        
        return True
        
    except Exception as e:
        print(f"[!] Lỗi: {e}")
        return False


def extract_data(pdf_path: str, output_path: str, password: str):
    """
    Trích xuất file ẩn từ PDF.
    """
    if not os.path.exists(pdf_path):
        print(f"[!] Lỗi: Không tìm thấy file '{pdf_path}'")
        return False
    
    try:
        # Đọc file
        with open(pdf_path, 'rb') as f:
            content = f.read()
        
        # Quét ngược tìm dữ liệu ẩn
        print(f"[*] Đang quét tìm dữ liệu ẩn...")
        hidden_pos = find_hidden_data_position(content)
        
        if hidden_pos == -1:
            print("[!] THẤT BẠI: Không tìm thấy dữ liệu ẩn trong file này.")
            print("    File có thể không chứa dữ liệu ẩn hoặc đã bị hỏng.")
            return False
        
        print(f"    - Tìm thấy dữ liệu ẩn tại offset: {hidden_pos}")
        
        # Đọc MAGIC
        magic = content[hidden_pos:hidden_pos + len(MAGIC)]
        if magic != MAGIC:
            print(f"[!] Lỗi: MAGIC không hợp lệ")
            return False
        
        # Đọc SALT và IV
        salt_start = hidden_pos + len(MAGIC)
        salt = content[salt_start:salt_start + SALT_SIZE]
        
        iv_start = salt_start + SALT_SIZE
        iv = content[iv_start:iv_start + IV_SIZE]
        
        # Đọc Ciphertext (phần còn lại)
        ciphertext_start = iv_start + IV_SIZE
        ciphertext = content[ciphertext_start:]
        
        print(f"[*] Thông tin dữ liệu ẩn:")
        print(f"    - MAGIC: {magic.decode()}")
        print(f"    - Kích thước mã hóa: {len(ciphertext)} bytes")
        
        print(f"[*] Đang giải mã dữ liệu (AES-256-CBC)...")
        
        # Giải mã
        try:
            plaintext = decrypt_data(ciphertext, password, salt, iv)
        except Exception as e:
            print(f"[!] THẤT BẠI: Mật khẩu không đúng hoặc dữ liệu bị hỏng!")
            return False
        
        # Ghi file đầu ra
        with open(output_path, 'wb') as f:
            f.write(plaintext)
        
        print(f"\n[+] THÀNH CÔNG!")
        print(f"    - Đã trích xuất: '{output_path}'")
        print(f"    - Kích thước: {len(plaintext)} bytes")
        
        return True
        
    except Exception as e:
        print(f"[!] Lỗi: {e}")
        return False

# ============================================================================
# GIAO DIỆN DÒNG LỆNH (CLI)
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="PDF Steganography",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ví dụ sử dụng:
  # Ẩn file vào PDF:
  python pdf_stego_simple.py hide document.pdf secret.txt -o output.pdf -p "mypassword"
  
  # Trích xuất file từ PDF:
  python pdf_stego_simple.py extract output.pdf -o recovered.txt -p "mypassword"

Cấu trúc dữ liệu ẩn (đơn giản):
  +------------------+
  |      MAGIC       |  8 bytes: Chữ ký nhận diện (PSTEGO01)
  +------------------+
  |      SALT        |  16 bytes: Salt cho PBKDF2
  +------------------+
  |       IV         |  16 bytes: Initialization Vector cho AES-CBC
  +------------------+
  |  Encrypted Data  |  Variable: Dữ liệu đã mã hóa AES-256-CBC
  +------------------+
        """
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Lệnh', required=True)
    
    # --- Lệnh HIDE ---
    parser_hide = subparsers.add_parser('hide', help='Ẩn file vào PDF')
    parser_hide.add_argument('pdf', help='File PDF gốc')
    parser_hide.add_argument('secret', help='File cần ẩn')
    parser_hide.add_argument('-o', '--output', default='output.pdf', help='File PDF đầu ra')
    parser_hide.add_argument('-p', '--password', help='Mật khẩu (nếu không cung cấp sẽ hỏi)')
    
    # --- Lệnh EXTRACT ---
    parser_extract = subparsers.add_parser('extract', help='Trích xuất file từ PDF')
    parser_extract.add_argument('pdf', help='File PDF chứa dữ liệu ẩn')
    parser_extract.add_argument('-o', '--output', required=True, help='File đầu ra')
    parser_extract.add_argument('-p', '--password', help='Mật khẩu')
    
    args = parser.parse_args()
    
    # Xử lý mật khẩu
    password = args.password
    if not password:
        password = getpass("Nhập mật khẩu: ")
        if args.command == 'hide':
            password_confirm = getpass("Xác nhận mật khẩu: ")
            if password != password_confirm:
                print("[!] Lỗi: Mật khẩu không khớp!")
                sys.exit(1)
    
    # Điều hướng lệnh
    if args.command == 'hide':
        print("\n" + "=" * 50)
        print("CHẾ ĐỘ ẨN FILE (EMBEDDING MODE)")
        print("=" * 50 + "\n")
        
        success = hide_data(args.pdf, args.secret, args.output, password)
        sys.exit(0 if success else 1)
        
    elif args.command == 'extract':
        print("\n" + "=" * 50)
        print("CHẾ ĐỘ TRÍCH XUẤT (EXTRACTION MODE)")
        print("=" * 50 + "\n")
        
        success = extract_data(args.pdf, args.output, password)
        sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()