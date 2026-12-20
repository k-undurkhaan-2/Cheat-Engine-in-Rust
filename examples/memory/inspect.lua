-- Run through the existing attached-session Lua host from the package root.
local bytes = '48 89 C0 66 0F EF C0 C3'
local result = cer.memory.disasm { bytes=bytes, arch='x64', base='1000' }
assert(result.complete and #result.instructions == 3)
assert(result.instructions[1].address == '0x0000000000001000')
local file = cer.memory.disasm { file='examples/memory/sample.bin', arch='x64', base='1000' }
assert(file.complete and file.instructions[2].text == result.instructions[2].text)
local dump = cer.memory.dump { bytes=bytes, arch='x64', base='1000', length=10 }
assert(not dump.complete and dump.bytes[9] == false)
print(result.instructions[1].text, result.instructions[2].text)
