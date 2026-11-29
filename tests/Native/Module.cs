using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

internal unsafe sealed class Module {
    private readonly nint _library;
    private readonly delegate* unmanaged[Cdecl]<byte*,int,nint,nint,byte**,int*,int> _request;
    private readonly delegate* unmanaged[Cdecl]<byte*,int,nint,nint,byte*,int,byte**,int*,int> _preview;
    private readonly delegate* unmanaged[Cdecl]<byte*,int,nint,nint,nint*,byte**,int*,int> _open;
    private readonly delegate* unmanaged[Cdecl]<nint,long,byte*,int,nint,nint,int*,int> _read;
    private readonly delegate* unmanaged[Cdecl]<nint,void> _close;
    private readonly delegate* unmanaged[Cdecl]<byte*,void> _release;

    internal Module(string path) {
        _library = NativeLibrary.Load(Path.GetFullPath(path));
        nint Export(string name) => NativeLibrary.GetExport(_library,name);
        if (((delegate* unmanaged[Cdecl]<uint>)Export("mnx_plugin_abi_version"))() != 1) throw new Exception("ABI mismatch");
        _request = (delegate* unmanaged[Cdecl]<byte*,int,nint,nint,byte**,int*,int>)Export("mnx_plugin_request");
        _preview = (delegate* unmanaged[Cdecl]<byte*,int,nint,nint,byte*,int,byte**,int*,int>)Export("mnx_plugin_read_entry");
        _open = (delegate* unmanaged[Cdecl]<byte*,int,nint,nint,nint*,byte**,int*,int>)Export("mnx_plugin_open_entry_stream");
        _read = (delegate* unmanaged[Cdecl]<nint,long,byte*,int,nint,nint,int*,int>)Export("mnx_plugin_read_entry_at");
        _close = (delegate* unmanaged[Cdecl]<nint,void>)Export("mnx_plugin_close_entry_stream");
        _release = (delegate* unmanaged[Cdecl]<byte*,void>)Export("mnx_plugin_release");
        }

    internal JsonObject Invoke(string operation, object fields, byte[]? preview = null, bool cancel = false, bool expectError = false) {
        byte[] query = Query(operation, fields);
        byte* result = null;
        int size = 0;
        nint callback = cancel ? (nint)(delegate* unmanaged[Cdecl]<nint,int>)&Cancel : 0;
        fixed (byte* data = query, buffer = preview) {
            int status = preview == null ? _request(data,query.Length,callback,0,&result,&size)
                : _preview(data,query.Length,callback,0,buffer,preview.Length,&result,&size);
            JsonObject response = Response(status,result,size);
            if (expectError != (response["error"] != null) || (bool?)response["cancelled"] != cancel)
                throw new Exception(operation + ": " + response);
            return response;
            }
        }

    internal void VerifySeek(object fields, byte[] expected) {
        byte[] query = Query("openEntryStream",fields);
        byte* result = null;
        int size = 0;
        nint handle = 0;
        fixed (byte* data = query) {
            int status = _open(data,query.Length,0,0,&handle,&result,&size);
            JsonObject response = Response(status,result,size);
            if (handle == 0 || response["error"] != null) throw new Exception(response.ToString());
            }
        try {
            foreach (int offset in new[]{37,0,expected.Length-2,expected.Length}) {
                byte[] block = new byte[120];
                int count = 0;
                fixed (byte* dest = block) {
                    if (_read(handle,offset,dest,block.Length,0,0,&count) != 0) throw new Exception("Read failed");
                    }
                if (count != Math.Min(block.Length,expected.Length-offset) || !block.AsSpan(0,count).SequenceEqual(expected.AsSpan(offset,count)))
                    throw new Exception("Seek mismatch");
                }
            }
        finally { _close(handle); }
        }

    private static byte[] Query(string op, object fields) {
        JsonObject message = JsonSerializer.SerializeToNode(fields)!.AsObject();
        message["operation"] = op;
        message.TryAdd("hostVersion","2.1.3");
        message.TryAdd("minPluginVersion","1.0.0");
        message.TryAdd("maxPluginVersion","1.0.999");
        return JsonSerializer.SerializeToUtf8Bytes(message);
        }

    private JsonObject Response(int status, byte* result, int size) {
        try {
            if (status != 0 || result == null || size <= 0) throw new Exception("Native ABI failure");
            return JsonNode.Parse(new ReadOnlySpan<byte>(result,size))!.AsObject();
            }
        finally { _release(result); }
        }
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Cancel(nint state) => 1;
    }
