
import os
import hashlib
import pickle

# CWE-259: Hardcoded Password
password = "admin123"

# CWE-327: Weak Cryptographic Hash
user_hash = hashlib.md5(password.encode()).hexdigest()

# CWE-78: Potential OS Command Injection
user_input = input("Enter filename: ")
os.system("echo " + user_input)

# CWE-95: Dynamic Code Evaluation
expression = input("Enter expression: ")
result = eval(expression)

# CWE-502: Unsafe Deserialization
with open("data.pkl", "rb") as file:
    data = pickle.load(file)

print("Password:", password)
print("Hash:", user_hash)
print("Result:", result)

