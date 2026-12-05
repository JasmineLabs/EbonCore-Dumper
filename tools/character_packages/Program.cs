using System.Text;
using CUE4Parse.Encryption.Aes;
using CUE4Parse.FileProvider;
using CUE4Parse.MappingsProvider.Usmap;
using CUE4Parse.UE4.Objects.Core.Misc;
using CUE4Parse.UE4.VirtualFileSystem;
using CUE4Parse.UE4.Versions;
using Newtonsoft.Json;

// One mount per offline catalog. Only the parent process writes output files.
Console.InputEncoding = new UTF8Encoding(false);
Console.OutputEncoding = new UTF8Encoding(false);
var protocol = Console.Out;
Console.SetOut(Console.Error);
void Reply(object value)
{
    protocol.WriteLine(JsonConvert.SerializeObject(value));
    protocol.Flush();
}

try
{
    if (args.Length is < 1 or > 2) throw new ArgumentException("Expected Content directory and optional .usmap");
    using var provider = new DefaultFileProvider(args[0], SearchOption.AllDirectories,
        new VersionContainer(EGame.GAME_NevernessToEverness), StringComparer.OrdinalIgnoreCase);
    provider.Initialize();
    if (args.Length == 2) provider.MappingsContainer = new FileUsmapTypeMappingsProvider(args[1]);
    provider.Mount();
    var key = Environment.GetEnvironmentVariable("EBON_AES_KEY");
    if (!string.IsNullOrWhiteSpace(key))
    {
        try { provider.SubmitKey(new FGuid(), new FAesKey(key.Trim())); }
        catch (Exception) { throw new InvalidDataException("The supplied offline container key could not be used"); }
    }
    Reply(new { status = "ready", indexed_files = provider.Files.Count,
        mounted = provider.MountedVfs.Select(v => v.Name).Order().ToArray(),
        unmounted = provider.UnloadedVfs.Select(v => v.Name).Order().ToArray(),
        required_keys = provider.RequiredKeys.Count });
    while (Console.ReadLine() is { } package)
    {
        if (!package.StartsWith("/Game/", StringComparison.Ordinal) || package[6..].Split('/').Any(
                part => part.Length == 0 || part.Any(c => !char.IsLetterOrDigit(c) && c is not ('_' or '-' or ' '))))
            throw new InvalidDataException("Invalid package path");
        var path = "HT/Content/" + package[6..] + ".uasset";
        if (!provider.Files.TryGetValue(path, out var file))
        {
            Reply(new { package, status = "not_mounted" });
            continue;
        }
        try
        {
            var exports = provider.LoadPackage(file).GetExports().ToArray();
            if (exports.Length == 0) throw new InvalidDataException("No decoded exports");
            var json = JsonConvert.SerializeObject(new { package, status = "decoded", source = file.Path,
                container = (file as VfsEntry)?.Vfs.Name, exports });
            if (Encoding.UTF8.GetByteCount(json) > 64 * 1024 * 1024 - 2)
            {
                Reply(new { package, status = "exceeds_size_limit" });
                continue;
            }
            protocol.WriteLine(json);
            protocol.Flush();
        }
        catch (Exception ex)
        {
            Reply(new { package, status = "decode_failed", error = ex.GetType().Name });
        }
    }
    return 0;
}
catch (Exception ex)
{
    Reply(new { status = "failed", error = ex.GetType().Name });
    return 2;
}
