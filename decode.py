import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

# 你提供的 Base64 私钥（PKCS#8 格式）
private_key_b64 = (
    "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAqhHyZfSsYourNxaY"
    "7Nt+PrgrxkiA50efORdI5U5lsW79MmFnusUA355oaSXcLhu5xxB38SMSyP2KvuKN"
    "PuH3owIDAQABAkAfoiLyL+Z4lf4Myxk6xUDgLaWGximj20CUf+5BKKnlrK+Ed8gA"
    "kM0HqoTt2UZwA5E2MzS4EI2gjfQhz5X28uqxAiEA3wNFxfrCZlSZHb0gn2zDpWow"
    "cSxQAgiCstxGUoOqlW8CIQDDOerGKH5OmCJ4Z21v+F25WaHYPxCFMvwxpcw99Ecv"
    "DQIgIdhDTIqD2jfYjPTY8Jj3EDGPbH2HHuffvflECt3Ek60CIQCFRlCkHpi7hthh"
    "YhovyloRYsM+IS9h/0BzlEAuO0ktMQIgSPT3aFAgJYwKpqRYKlLDVcflZFCKY7u3"
    "UP8iWi1Qw0Y="
)

def load_private_key(b64_str: str):
    # Base64 -> DER 字节
    der = base64.b64decode(b64_str)
    # 该字符串是 PKCS#8 格式；JSEncrypt 的 setPrivateKey 也接受它
    return serialization.load_der_private_key(der, password=None)

def decrypt(encrypted_b64: str) -> str:
    key = load_private_key(private_key_b64)
    ciphertext = base64.b64decode(encrypted_b64)

    # JSEncrypt 默认使用 PKCS#1 v1.5 填充
    plaintext = key.decrypt(
        ciphertext,
        padding.PKCS1v15()
    )
    return plaintext.decode("utf-8")

if __name__ == "__main__":
    encrypted = input("请输入要解密的 Base64 字符串: ")
    print(decrypt(encrypted))