// The SHA-256 of a release file, and one command that checks a downloaded copy.
// GitHub computes the value when a file is uploaded and lists it as `digest`.

// "sha256:<64 hex>" -> the hex, or "" when GitHub gives none.
export const sha256Of = (asset) => (/^sha256:([0-9a-f]{64})$/.exec((asset && asset.digest) || "") || [])[1] || "";

// { where, cmd, good }: where to run it, the command, and what it says for a good file.
// null for a file name that could not be put in a command safely.
export function checkCommand(file, sha) {
  if (!/^[\w][\w.-]*$/.test(file) || !/^[0-9a-f]{64}$/.test(sha)) return null;
  if (/\.exe$/i.test(file)) return { where: "PowerShell", cmd: `(Get-FileHash .\\${file}).Hash -eq "${sha}"`, good: "True" };
  if (/\.dmg$/i.test(file)) return { where: "Terminal", cmd: `echo "${sha}  ${file}" | shasum -a 256 -c`, good: `${file}: OK` };
  return { where: "a terminal", cmd: `echo "${sha}  ${file}" | sha256sum -c`, good: `${file}: OK` };
}

// The steps as HTML, or "" when there is no checksum. The values above allow no markup.
export function checksumHtml(asset) {
  const c = asset && checkCommand(asset.name || "", sha256Of(asset));
  if (!c) return "";
  return `<details class="dl-sum"><summary>Check this download</summary>
    <div class="dl-sum-l">SHA-256 of ${asset.name}</div><code data-cmd>${sha256Of(asset)}</code>
    <ol><li>Open ${c.where} in the folder with the download.</li>
    <li>Run:<code data-cmd>${c.cmd}</code></li>
    <li>It must say <b>${c.good}</b>. If it says anything else, delete the file and download it again. If that fails too, write to security@darknode.ai.</li></ol></details>`;
}
