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

## Why the file offset can go backwards

Suppose the first two TPI blocks are **9** and **4**. With 4,096 bytes per
block, a 32-byte read at logical offset 4,080 has two parts.

| Logical bytes in TPI | File block | First byte in the file | Length |
| --- | --- | --- | --- |
| 4,080 to 4,095 | 9 | 9 × 4,096 + 4,080 = 40,944 | 16 |
| 4,096 to 4,111 | 4 | 4 × 4,096 = 16,384 | 16 |

Continuing past the end of file block 9 would read from block 10.
The block list is what tells the reader to go back to block 4. Your block numbers, GUIDs and record counts will vary with the build.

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
