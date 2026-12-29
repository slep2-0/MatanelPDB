// SPDX-License-Identifier: Apache-2.0
// Windows x64 host example for the two local builds made by Run.ps1.
// This test harness was written by Codex. It uses the existing parser as-is.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>

#include "MatanelPDB.h"
#include "msf/msf.h"
#include "pdb/PdbInfo.h"
#include "pdb/Tpi.h"
#include "pe/Rsds.h"

#include <cstddef>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
namespace PE = MatanelPDB::PEUtils;
namespace MSF = MatanelPDB::MSF;
namespace PDB = MatanelPDB::PDB;
using Bytes = std::vector<unsigned char>;
static_assert(sizeof(size_t) == 8, "Build the example with the x64 toolset");

void Require(bool condition, const char* step)
{
    if (!condition) throw std::runtime_error(step);
}

template <typename Status>
void Check(Status status, const char* step)
{
    Require(status == Status::Success, step);
}

// The executable is loaded, so AddressOfRawData is an RVA in this view.
// The borrowed PDB name stays valid for the lifetime of this process.
PE::RsdsInfo ReadImageIdentity()
{
    MODULEINFO image = {};
    Require(GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(nullptr),
        &image, sizeof(image)) != FALSE, "image bounds");

    auto View = [&](size_t rva, size_t size) {
        Require(rva <= image.SizeOfImage && size <= image.SizeOfImage - rva, "image range");
        return PE::ImageView{static_cast<const unsigned char*>(image.lpBaseOfDll) + rva, size};
    };

    PE::HeaderInfo header = {};
    Check(PE::ParseDebugHeader(View(0, image.SizeOfImage), &header), "PE header");
    PE::Wire::DebugDirectory entry = {};
    Check(PE::FindCodeViewDebugEntry(View(header.DebugDirectoryRva,
        header.DebugDirectorySize), &entry), "CodeView directory");
    PE::RsdsInfo id = {};
    Check(PE::ParseRsds(View(entry.AddressOfRawData, entry.SizeOfData), &id), "RSDS");
    return id;
}

Bytes LoadLocalPdb(const wchar_t* path)
{
    std::ifstream file(std::filesystem::path(path), std::ios::binary | std::ios::ate);
    const auto size = static_cast<std::streamoff>(file.tellg());
    Require(size > 0 && size <= 64 * 1024 * 1024, "expected a local sample PDB up to 64 MiB");
    Bytes bytes(static_cast<size_t>(size));
    file.seekg(0);
    Require(bool(file.read(reinterpret_cast<char*>(bytes.data()), size)), "read sample PDB");
    return bytes;
}

void CountRecords(const Bytes& types)
{
    PDB::TpiHeader header = {};
    Check(PDB::ParseTpiHeader(types.data(), types.size(), &header), "TPI header");
    size_t offset = header.HeaderSize;
    const size_t end = offset + header.TypeRecordBytes;
    Require(end <= types.size(), "TPI extent");

    size_t count = 0;
    while (offset < end) {
        PDB::TpiTypeRecordView record = {};
        Check(PDB::ParseTpiTypeRecord(types.data() + offset, end - offset, &record), "type record");
        Require(record.RecordByteSize && record.RecordByteSize <= end - offset, "record size");
        offset += record.RecordByteSize;
        ++count;
    }
    Require(count == header.TypeIndexEnd - header.TypeIndexBegin, "TPI count");
    std::printf("TPI     %zu records, %u bytes\n", count, header.TypeRecordBytes);
}

// Compare the range read with two physical spans from the stream's block list.
// The two file blocks may be adjacent, far apart, or in decreasing order.
void CheckBoundary(const Bytes& file, const Bytes& directory, const MSF::Msf7StreamInfo& stream,
                   size_t blockSize, const Bytes& range)
{
    const size_t list = stream.DirectoryBlockListByteOffset;
    MSF::Wire::U32 blocks[2] = {};
    Require(range.size() == 32 && blockSize >= 16, "boundary sample");
    Require(stream.BlockCount >= 2 && list <= directory.size() &&
        sizeof(blocks) <= directory.size() - list, "TPI block list");
    std::memcpy(blocks, directory.data() + list, sizeof(blocks)); // little-endian Windows x64

    const size_t start = blockSize - 16;
    for (size_t i = 0; i < 2; ++i) {
        Require(blocks[i] < file.size() / blockSize, "TPI file block");
        const size_t offset = blocks[i] * blockSize + (i == 0 ? start : 0);
        Require(std::memcmp(file.data() + offset, range.data() + 16 * i, 16) == 0, "range data");
    }
    std::printf("MSF     32 bytes at TPI offset %zu, file blocks %u and %u, both halves verified\n",
        start, blocks[0], blocks[1]);
}

void PrintId(const char* label, const unsigned char (&guid)[16], unsigned int age)
{
    std::printf("%-8s", label);
    // Display the three little-endian fields in the same order as DUMPBIN.
    for (int i : {3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15}) {
        if (i == 5 || i == 7 || i == 8 || i == 10) std::putchar('-');
        std::printf("%02X", static_cast<unsigned int>(guid[i]));
    }
    std::printf("  age %u\n", age);
}

bool Matches(const PE::RsdsInfo& image, const Bytes& bytes)
{
    MSF::FileView file{bytes.data(), bytes.size()};
    MSF::Msf7SuperblockInfo header = {};
    Check(MSF::ParseMsf7Superblock(file, &header), "MSF 7 superblock");
    Require(header.BlockSize >= 16 && header.NumDirectoryBytes <= bytes.size(), "directory size");

    std::vector<MSF::Wire::U32> map(BYTES_TO_BLOCKS(header.NumDirectoryBytes, header.BlockSize));
    size_t used = 0;
    Check(MSF::ReadMsf7DirectoryBlockMap(file, header, map.data(), map.size(), &used), "block map");
    Bytes dir(header.NumDirectoryBytes);
    Check(MSF::CopyMsf7StreamDirectory(file, header, map.data(), used, dir.data(), dir.size()),
        "copy stream directory");

    size_t count = 0;
    Require(MSF::ParseMsf7StreamDirectory(dir.data(), dir.size(), header, nullptr, 0, &count)
        == MSF::ParseStatus::BufferTooSmall && count > PDB::INDEX_TPI, "number of streams");
    std::vector<MSF::Msf7StreamInfo> streams(count);
    Check(MSF::ParseMsf7StreamDirectory(dir.data(), dir.size(), header, streams.data(),
        streams.size(), &count), "stream descriptors");

    auto Read = [&](const MSF::Msf7StreamInfo& stream, size_t offset, size_t size) {
        Require(size && size <= bytes.size(), "stream size");
        Bytes result(size);
        Check(MSF::CopyMsf7StreamRange(file, header, dir.data(), dir.size(), stream,
            offset, size, result.data(), result.size()), "stream range");
        return result;
    };
    const Bytes info = Read(streams[PDB::INDEX_PDB_INFO], 0, PDB::PdbInfoHeaderByteSize);
    PDB::PdbInfoHeader pdb = {};
    Check(PDB::ParsePdbInfoHeader(info.data(), info.size(), &pdb), "PDB Info");
    PrintId("EXE", image.Guid, image.Age);
    PrintId("PDB", pdb.Guid, pdb.Age);
    if (image.Age != pdb.Age || std::memcmp(image.Guid, pdb.Guid, sizeof(image.Guid)) != 0)
        return false;

    const auto& tpi = streams[PDB::INDEX_TPI];
    CheckBoundary(bytes, dir, tpi, header.BlockSize, Read(tpi, header.BlockSize - 16, 32));
    CountRecords(Read(tpi, 0, tpi.ByteSize));
    return true;
}
} // namespace

int wmain(int argc, wchar_t** argv) try
{
    Require(argc == 2, "usage: sample.exe <local sample.pdb>");
    const auto image = ReadImageIdentity();
    Require(std::string_view(image.PdbName, image.PdbNameLength) == "sample.pdb", "sample name");
    std::printf("Build %d expects sample.pdb\n", BUILD_ID);
    const bool match = Matches(image, LoadLocalPdb(argv[1]));
    std::puts(match ? "MATCH" : "MISMATCH");
    return match ? 0 : 1;
}
catch (const std::exception& error)
{
    std::fprintf(stderr, "Check failed at %s\n", error.what());
    return 2;
}
