from scan import classify
assert classify(b"client_secret='aaaaaaaaaaaaaaaaaaaaaaaa'")== (False,False)
assert classify(b"client_secret='"+b"Q8hK3xV9nR2wM4yJ6pL0sT7z"+b"'")== (False,True)
assert classify(b"gh"+b"p_"+b"X"*36)== (True,False)
assert classify(b"-----BEGIN "+b"PRIVATE KEY-----")== (True,False)
print('V0.5.0 counts-only scanner synthetic pattern and entropy tests passed')
