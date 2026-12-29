# Two builds, one PDB filename

Run this from the repository root in an **x64 Visual Studio Developer
PowerShell** with MSVC and the Windows SDK.

```powershell
.\examples\identity\Run.ps1
```

[Run.ps1](Run.ps1) builds [Match.cpp](Match.cpp) twice with different build
IDs. It puts the results in a new temporary directory and prints its path.
Each executable has `sample.pdb` in its CodeView record. The directory names
are different, the recorded filename is identical.

| Executable | PDB from build 1 | PDB from build 2 |
| --- | --- | --- |
| Build 1 | MATCH | MISMATCH |
| Build 2 | MISMATCH | MATCH |

## What the example checks

1. Read the debug directory from the running image. Its CodeView entry
   points to the [RSDS data](../../src/pe/Rsds.cpp). The example uses
   the RVA because the image is already mapped.
2. Open the local PDB, read its MSF 7 directory and copy the 28-byte
   [PDB Info header](../../src/pdb/PdbInfo.cpp) from stream 1. Compare
   the GUID and age with the executable. A mismatch stops here.
3. From stream 2 (TPI), [read a range](../../src/msf/msf.cpp) starting
   16 bytes before the end of the first block. Check each half against
   the corresponding bytes in the original file.
4. Walk the [TPI record boundaries](../../src/pdb/Tpi.cpp). Check that
   the records consume the declared byte range and that the count equals
   `TypeIndexEnd - TypeIndexBegin`.

## Where did the last letter of Matanel go?

In one MSVC x64 build of this example, a type name in the PDB was split
right after `Matane`. The type was the parser's own
[TpiHeader](https://github.com/slep2-0/MatanelPDB/blob/a10abf54863067dedd6461a2ace5976a2268d60e/src/pdb/Tpi.h#L26-L42).

```text
File block 337, last 6 bytes     Matane
File block 223, first 20 bytes         lPDB::PDB::TpiHeader
```

The type information stream (TPI, stream 2) started with file blocks
`[337, 223, 224, ...]`. This PDB used 4,096 bytes per block. The 26 bytes
of the name were consecutive in the stream.

| Offset in TPI | File block | File offset | Bytes |
| ---: | ---: | ---: | ---: |
| 4,090 | 337 | 337 × 4,096 + 4,090 = 1,384,442 | 6 |
| 4,096 | 223 | 223 × 4,096 = 913,408 | 20 |

Reading straight through would have landed in block 338, part of the IPI
hash stream in this file. The read would still be inside the file. The
`l` was 460 KiB earlier than that, at the start of block 223.

[CopyMsf7StreamRange](https://github.com/slep2-0/MatanelPDB/blob/a10abf54863067dedd6461a2ace5976a2268d60e/src/msf/msf.cpp#L778-L806)
looks up the file block again each time it crosses a block boundary.
In this sample, reading 26 bytes at TPI offset 4,090 returned
`MatanelPDB::PDB::TpiHeader`. LLVM confirmed the name was in an
80-byte `LF_STRUCTURE` record at type index `0x102C`. The structure
itself is 56 bytes.

The [example](Match.cpp) checks a 32-byte range starting at 4,080 against
the two file blocks and walks all the type records. It doesn't look for a
particular name. Even a rebuild from the same sources can put a different
record at that boundary.

## Check the result independently

Use the directory printed by the script. From its `1` subdirectory, run

```powershell
dumpbin.exe /headers .\sample.exe | Select-String 'RSDS'
llvm-pdbutil.exe dump --summary --streams --stream-blocks --type-stats .\sample.pdb
```

DUMPBIN shows the executable's CodeView GUID, age and filename. The second
command is optional and needs LLVM. Compare the summary GUID and age, the
first two TPI file blocks, and the type record total. The TPI stream size
also includes the header. The record byte count excludes it.

To try the wrong pair from that same directory, run

```powershell
.\sample.exe ..\2\sample.pdb
$LASTEXITCODE
```

The program returns 0 for a match, 1 for an identity mismatch and 2 for a
read or parse error. Use the locally generated samples. The example expects
a 64-bit MSVC build, an MSF 7 PDB up to 64 MiB and a TPI stream long enough
to span the boundary. It checks these samples, without decoding type bodies
or resolving symbols.

Codex wrote this host example and build script to exercise the existing
MatanelPDB parser. No sample executables or PDBs are stored in the repository.
