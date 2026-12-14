# Xbox Scarlett archive support for MNXArchiver

`ext.format.xbox-scarlett.mnxp` opens RPF9 game archives and XVD v3 / XVC v1–2 disk images directly in MNXArchiver. It exposes files for browsing, previews, streaming and extraction. You can also create archives from a folder, add or replace files, and delete files or directories. Disk edits rebuild the filesystem in a sibling staging file and replace the original after validating the rebuilt catalogue. Allow enough free space for a second image.

## Install

Use **MNXArchiver 3.0** for plugin 2.0.0. Its descriptor accepts hosts 2.1.3 through 3.0.999, but earlier stock hosts only accept plugin 1.0 releases. Hosts before 2.1.3 also check signatures only at the beginning of a file; XVD and XVC identify themselves at byte 512.

**CPU requirement for plugin 2.0.0:** the default Linux x64 and Windows x64 NativeAOT builds require an **x86-64-v3 CPU and OS support for AVX2**. AVX-512 is not required or enabled by this target. This version changes the CPU baseline; native plugin ABI 1 is unchanged.

- **Linux x64** — Install the RPM or DEB alongside the matching MNXArchiver package, or unzip the portable plugin into `${XDG_CONFIG_HOME:-$HOME/.config}/mnxarchiver/plugins/`.
- **Windows x64** — Unzip the plugin into `%APPDATA%\mnxarchiver\plugins\`.
- Restart MNXArchiver. **Help → About** lists the provider as **Xbox Scarlett**. **Help → Open Plugins Dir** opens the per-user plugin folder. Only the single native `.mnxp` file is needed there.

[Download the plugin](https://github.com/Mashrien/ext.format.xbox-scarlett/releases) · [MNXArchiver](https://github.com/Mashrien/MNXArchiver/releases)

## Format support

| Format | Read | Create and edit |
| --- | --- | --- |
| RPF9 (`.rpf`) | Native table entries, stored, zlib and raw DEFLATE, resources and supported keyed archives. Original names can be absent from the format. Those entries appear under stable slot/hash names. | Writes clear native RPF9 tables and payloads. An optional trailing name index preserves paths and empty directories in MNX. Edits are restricted to layouts whose hash/type and content metadata can be preserved. |
| XVD v3 (`.xvd`) | Fixed or dynamic disk, including supported sparse and caller-keyed layouts. Browse an NTFS volume or supported partition table without mounting it. | Creates a fixed, unsigned, unencrypted XVD containing NTFS 3.1. Edits rebuild images with the supported authoring profile. |
| XVC v1/v2 (`.xvc`) | Region metadata, supported region-key layouts, NTFS files and folders. | Creates an unsigned fixed-disk XVC. The default descriptor is v2. Set `SCARLETT_XVC_VERSION=1` to create v1. Rebuilding preserves the descriptor version, volume ID and creation time. |

**Editing an existing disk image.** The provider enables write operations only when it recognizes the authored container profile and its NTFS metadata passes validation. Foreign or signed images remain available for reading where supported. To create an editable copy, extract the files you want and choose **Create Xbox Scarlett archive**. This produces a new unsigned image. Retail signing and console deployment are outside the authoring profile.

**Keys.** Keyed inputs use only material supplied by the caller. Start the archiver with the applicable environment settings. No keys are included in this project.

- `MNX_RPF9_EXECUTABLE` — path to the supported, caller-owned executable for RPF9 selector 9 and algorithm 17.
- `SCARLETT_XVD_CIK` — a 32-byte XVD content key. Alternatively, set `SCARLETT_XVD_ODK_<decimal slot>` to the applicable offline distribution key.
- `SCARLETT_XVC_CIK_<ID>` — XVC region key, where ID is the uppercase hex of the 16 on-disk GUID bytes. The XVD/XVC key values each contain exactly 64 hex digits.

## Build and verify

All runtime format, filesystem, archive editing, preview and ABI code is C# using the .NET standard library. NativeAOT compiles it into one shared library. The plugin runs without an installed .NET runtime, Rust, a mount, an emulator or a format utility.

With the .NET 10 SDK, build on Linux with Clang and the zlib development headers, or on Windows with Visual Studio C++ build tools and a Windows SDK.

The `x86-64-v3` default applies only to `linux-x64` and `win-x64` NativeAOT builds. An explicit `IlcInstructionSet` value takes precedence; for a baseline x64 build, use `dotnet publish -c Release -r linux-x64 -p:IlcInstructionSet=x86-64` (or `win-x64` on Windows). Other architectures keep their existing compiler defaults. The XVD XOR helper uses up to 256-bit vectors, with 128-bit and scalar fallbacks in builds that retain them.

```sh
./build.sh linux-x64 /tmp/scarlett
dotnet run --project tests/Native -c Release -- /tmp/scarlett/ext.format.xbox-scarlett.mnxp
```

```powershell
./build.ps1 win-x64 C:\build\scarlett
dotnet run --project tests/Native -c Release -- C:\build\scarlett\ext.format.xbox-scarlett.mnxp
```

Run the focused XVD XOR parity and XTS checks without the disk-image suite:

```sh
dotnet run --project tests/Xvd -c Release -- --cpu-checks
DOTNET_TieredCompilation=0 DOTNET_EnableAVX512F=0 dotnet run --project tests/Xvd -c Release -- --cpu-checks --benchmark
```

`Rpf/`, `Xvd/`, and `Ntfs/` implement the three format layers. `NativeExports.cs` implements the MNX ABI. `ArchiveEditor.cs` handles staged mutations, while `ArchiveOperations.cs` and `EntryReader.cs` handle output and preview I/O. The project includes a reproducible NTFS seed and dedicated format tests.

[Reference reader](https://github.com/Mashrien/game-archive-stream) · [NTFS writer and seed](Ntfs/Seed.md) · [Source credits](THIRD-PARTY.txt) · [GPL-3.0-only](LICENSE)

## Host compatibility and build numbering

This revision targets MNXArchiver **3.1** and `mnx` **1.4** (host contract 3.1). `mnxi` does not load archive modules. Release 2.1.0 uses an automatically incremented fourth version component from `BuildNumber.txt`; the native descriptor reports that exact assembly version. A normal project build or publish reserves a new counter. Set `PluginBuildNumber` explicitly only when reproducing an already reserved release across platforms.
