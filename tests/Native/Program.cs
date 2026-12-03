using System.Security.Cryptography;
using System.Text.Json.Nodes;

bool editsOnly = args.Length == 2 && args[1] == "--edits-only";
Module plugin = new(args[0]);
bool keepFixture = args.Length == 2 && !editsOnly;
string temp = keepFixture ? Path.GetFullPath(args[1]) : Directory.CreateTempSubdirectory().FullName;
Directory.CreateDirectory(temp);
try {
    JsonObject descriptor = plugin.Invoke("describe",new {});
    if ((string?)descriptor["format"]!["version"] != "2.0.0"
        || (string?)descriptor["format"]!["maxHostVersion"] != "3.0.999") {
        throw new Exception("Unexpected module release or host range");
        }
    JsonArray versions = descriptor["format"]!["versions"]!.AsArray();
    if ((int?)versions[1]!["magicOffset"] != 512 || (int?)versions[1]!["magicSize"] != 8 || (int?)versions[1]!["magicFlags"] != 1) throw new Exception("Missing explicit signature range");
    plugin.Invoke("negotiate",new {});
    plugin.Invoke("negotiate",new {hostVersion="2.1.2"},expectError:true);
    plugin.Invoke("negotiate",new {minPluginVersion="2.1.0"},expectError:true);
    string root = Directory.CreateDirectory(Path.Combine(temp,"folder")).FullName;
    Directory.CreateDirectory(Path.Combine(root,"empty"));
    string file = Path.Combine(root,"花.txt");
    byte[] data = new byte[180_000];
    new Random(451).NextBytes(data);
    File.WriteAllBytes(file,data);
    string add = Path.Combine(temp,"second.bin");
    File.WriteAllText(add,"initial");
    foreach (string extension in new[]{"rpf","xvd","xvc"}) {
        string archivePath = Path.Combine(temp,"sample."+extension);
        string member = "folder/花.txt";
        JsonObject created = plugin.Invoke("create", new {archivePath,sources=new[]{root}});
        CheckMember(created,member,data.Length,false);
        CheckMember(created,"folder/empty",0,true);
        if (!editsOnly) {
            string renamed=Path.Combine(temp,"different-extension.dat");
            File.Copy(archivePath,renamed,true);
            CheckMember(plugin.Invoke("open",new {archivePath=renamed}),member,data.Length,false);
            byte[] prefix=new byte[511];
            var entry = new {archivePath,entryPath=member,entrySize=data.Length};
            plugin.Invoke("read",entry,prefix);
            if (!prefix.AsSpan().SequenceEqual(data.AsSpan(0,prefix.Length))) throw new Exception("Preview mismatch");
            plugin.VerifySeek(entry,data);
            string destination=Path.Combine(temp,"out-"+extension);
            string empty=destination+"-empty";
            plugin.Invoke("extract",new {archivePath,outputs=new object[]{
                new {entryPath=member,destination}, new {entryPath="folder/empty",destination=empty,isDirectory=true}
                }});
            if (!Directory.Exists(empty) || !File.ReadAllBytes(destination).SequenceEqual(data)) throw new Exception("Extraction mismatch");
            }
        byte[] before=Hash(archivePath);
        plugin.Invoke("add",new {archivePath,sources=new[]{root}},expectError:true);
        plugin.Invoke("add",new {archivePath,sources=new[]{add}},cancel:true);
        if (!Hash(archivePath).SequenceEqual(before)) throw new Exception("Failed edit changed original");
        plugin.Invoke("add",new {archivePath,folder="folder",sources=new[]{add}});
        plugin.Invoke("replace",new {archivePath,entryPath="folder/second.bin",sources=new[]{file}});
        var replaced=new {archivePath,entryPath="folder/second.bin",entrySize=data.Length};
        CheckMember(plugin.Invoke("open", new {archivePath}), "folder/second.bin", data.Length, false);
        if (!editsOnly) {
            plugin.VerifySeek(replaced,data);
            }
        plugin.Invoke("delete",new {archivePath,entryPaths=new[]{"folder/empty","folder/second.bin"}});
        JsonObject final=plugin.Invoke("open",new {archivePath});
        if(final["entries"]!.AsArray().Any(n=>(string?)n!["path"] is "folder/second.bin" or "folder/empty")) throw new Exception("Delete failed");
        plugin.Invoke("create",new {archivePath,sources=new[]{add}},expectError:true);
        if (editsOnly) {
            Console.WriteLine($"PASS {extension}: staged add, overwrite, delete and cancellation");
            continue;
            }
        string bad = Path.Combine(temp,"bad."+extension);
        File.WriteAllBytes(bad,new byte[1024]);
        plugin.Invoke("open",new {archivePath=bad},expectError:true);
        Console.WriteLine($"PASS {extension}: create, identify by content, list, preview, seek, extract, add, replace, delete, cancel and collision");
        }
    }
finally {
    if (!keepFixture) Directory.Delete(temp,true);
    }

static byte[] Hash(string path) {
    using FileStream input = File.OpenRead(path);
    return SHA256.HashData(input);
    }
static void CheckMember(JsonObject result,string path,long size,bool directory) {
    if (!result["entries"]!.AsArray().Any(n=>(string?)n!["path"]==path && (long?)n["size"]==size && ((bool?)n["isDirectory"]??false)==directory))
        throw new Exception("Missing "+path+" in "+result);
    }
