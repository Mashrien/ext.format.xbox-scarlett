namespace Scarlett;

internal enum ArchiveKind { Rpf, Xvd, Xvc }

internal sealed class ArchiveSession : IDisposable {
    internal FileStream File { get; }
    internal ArchiveKind Kind { get; }
    internal ArchiveView View { get; }
    internal Dictionary<string, Member> Index { get; } = new(StringComparer.Ordinal);

    internal ArchiveSession(string path, Action check) {
        ArchivePaths.CheckFile(path);
        File = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        try {
            Kind = Identify(File);
            View = Kind == ArchiveKind.Rpf ? RpfFormat.Open(File, check) : XvdFormat.Open(File, check);
            foreach (Member member in View.Members) {
                check();
                string name = ArchivePaths.Entry(member.Path);
                if (name != member.Path || member.Length < 0 || (member.IsDirectory && member.Length != 0)) {
                    throw new InvalidDataException("The catalogue contains an invalid member.");
                    }
                if (Index.Count >= PluginProtocol.MaxEntries || !Index.TryAdd(name, member)) {
                    throw new InvalidDataException("The catalogue exceeds the listing limit or contains duplicate paths.");
                    }
                }
            }
        catch {
            File.Dispose();
            throw;
            }
        }

    private static ArchiveKind Identify(FileStream file) {
        Span<byte> magic = stackalloc byte[8];
        if (file.Length >= 4) {
            file.ReadExactly(magic[..4]);
            if (magic[..4].SequenceEqual("9FPR"u8)) {
                file.Position = 0;
                return ArchiveKind.Rpf;
                }
            }
        if (file.Length >= 520) {
            file.Position = 512;
            file.ReadExactly(magic);
            if (magic.SequenceEqual("msft-xvd"u8)) {
                file.Position = 0;
                bool xvc = XvdFormat.IsXvc(file);
                file.Position = 0;
                return xvc ? ArchiveKind.Xvc : ArchiveKind.Xvd;
                }
            }
        throw new InvalidDataException("The file has no RPF9 or XVD/XVC signature.");
        }

    internal Member Find(string? path) {
        string name = ArchivePaths.Entry(path);
        if (!Index.TryGetValue(name, out Member? member)) {
            if (Kind == ArchiveKind.Rpf) {
                Member? matched = RpfFormat.FindByHash(Index.Values, name);
                if (matched != null) {
                    return matched;
                    }
                }
            throw new FileNotFoundException("Archive member does not exist: " + name);
            }
        return member;
        }

    internal PluginResponse Listing() {
        return new PluginResponse {
            ArchiveVersion = Kind == ArchiveKind.Rpf ? "9.0" : "3.0",
            AvailableActions = View.CanRewrite ? NativeExports.AllActions : NativeExports.ReadActions,
            Entries = Index.Values.Select(m => new PluginEntry(m.Path, m.Length, m.IsDirectory)).ToArray()
            };
        }

    public void Dispose() => File.Dispose();
    }
