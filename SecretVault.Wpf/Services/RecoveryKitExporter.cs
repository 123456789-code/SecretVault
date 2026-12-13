using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using SecretVault.Core.Services;

namespace SecretVault.Wpf.Services;

public sealed class RecoveryKitExportResult {
	public string ZipFilePath { get; init; } = string.Empty;
	public long ZipSizeBytes { get; init; }
	public bool IncludedNativeExe { get; init; }
}

public static class RecoveryKitExporter {
	private const string ROOT_FOLDER = "SecretVault-Recovery-Kit";

	public static RecoveryKitExportResult ExportZip(VaultService vault_service, string destination_zip_path) {
		string full_zip = Path.GetFullPath(destination_zip_path);
		string? target_dir = Path.GetDirectoryName(full_zip);
		if (!string.IsNullOrEmpty(target_dir)) {
			Directory.CreateDirectory(target_dir);
		}

		string? recovery_exe = LocateAsset("SecretVault.Recovery.exe");
		string? recover_py = LocateAsset("recover.py");
		string? spec_md = LocateAsset("SPEC_v2.md");

		if (string.IsNullOrEmpty(recovery_exe)) {
			throw new FileNotFoundException(
				"未找到原生最小解密器 SecretVault.Recovery.exe（请使用发布版/安装版，或先运行 scripts/Build-RecoveryKit.ps1 编译 C++ 解密器）。");
		}

		if (string.IsNullOrEmpty(recover_py) || string.IsNullOrEmpty(spec_md)) {
			throw new FileNotFoundException("未找到随包附带的 recover.py 或 SPEC_v2.md 文件。");
		}

		byte[] vault_bytes = vault_service.SerializeCurrentVaultUtf8();
		string tmp_zip = $"{full_zip}.{Guid.NewGuid():N}.tmp";

		try {
			using (var fs = new FileStream(tmp_zip, FileMode.CreateNew, FileAccess.Write, FileShare.None))
			using (var archive = new ZipArchive(fs, ZipArchiveMode.Create, leaveOpen: false)) {
				var checksum_lines = new List<string>();

				AddImmutableFile(archive, recovery_exe, "SecretVault.Recovery.exe", checksum_lines);
				AddImmutableFile(archive, recover_py, "recover.py", checksum_lines);
				AddImmutableFile(archive, spec_md, "SPEC_v2.md", checksum_lines);

				byte[] checksum_bytes = Encoding.ASCII.GetBytes(string.Join("\r\n", checksum_lines) + "\r\n");
				AddBytesEntry(archive, $"{ROOT_FOLDER}/immutable/SHA256SUMS.txt", checksum_bytes);

				AddBytesEntry(archive, $"{ROOT_FOLDER}/live/vault.json", vault_bytes);
			}

			File.Move(tmp_zip, full_zip, overwrite: true);
			var info = new FileInfo(full_zip);
			return new RecoveryKitExportResult {
				ZipFilePath = full_zip,
				ZipSizeBytes = info.Length,
				IncludedNativeExe = true
			};
		}
		finally {
			if (File.Exists(tmp_zip)) {
				try {
					File.Delete(tmp_zip);
				}
				catch {
				}
			}
		}
	}

	private static void AddImmutableFile(
		ZipArchive archive,
		string source_file_path,
		string entry_name,
		List<string> checksum_lines) {
		byte[] bytes = File.ReadAllBytes(source_file_path);
		string sha256_hex = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
		checksum_lines.Add($"{sha256_hex}  {entry_name}");
		AddBytesEntry(archive, $"{ROOT_FOLDER}/immutable/{entry_name}", bytes);
	}

	private static void AddBytesEntry(ZipArchive archive, string entry_path, byte[] data) {
		ZipArchiveEntry entry = archive.CreateEntry(entry_path, CompressionLevel.Optimal);
		using Stream stream = entry.Open();
		stream.Write(data, 0, data.Length);
	}

	private static string? LocateAsset(string file_name) {
		string base_dir = AppContext.BaseDirectory;
		string[] candidates = [
			Path.Combine(base_dir, "recovery", file_name),
			Path.Combine(base_dir, file_name),
			Path.GetFullPath(Path.Combine(base_dir, "..", "..", "..", "..", "recovery", file_name)),
			Path.GetFullPath(Path.Combine(base_dir, "..", "..", "..", "..", "artifacts", "SecretVault-Recovery-Kit", "immutable", file_name))
		];

		foreach (string candidate in candidates) {
			if (File.Exists(candidate)) {
				return candidate;
			}
		}

		return null;
	}
}
