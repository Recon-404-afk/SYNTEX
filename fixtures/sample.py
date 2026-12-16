# Static analysis fixture only. Do not execute.
import hashlib
password = 'fictional-password'
def example(user_input):
    return eval(user_input)
def weak_hash(data):
    return hashlib.md5(data).hexdigest()
