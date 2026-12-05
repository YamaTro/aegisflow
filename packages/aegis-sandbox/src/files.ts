export type SandboxFiles = Record<string, string>;

/**
 * In-memory virtual filesystem.
 *
 * Paths are normalised and can never escape the root, which is what the
 * `block_untrusted_path_traversal` rule assumes.
 */
export class VirtualFileSystem {
  private readonly files = new Map<string, string>();

  constructor(seed: SandboxFiles = {}) {
    for (const [path, content] of Object.entries(seed)) this.write(path, content);
  }

  static normalize(path: string): string {
    const parts = path.split('/').filter((p) => p.length > 0 && p !== '.');
    if (parts.some((p) => p === '..')) return '../' + parts.join('/');
    return parts.join('/');
  }

  write(path: string, content: string): void {
    const key = VirtualFileSystem.normalize(path);
    if (key.startsWith('..')) throw new Error('path escapes the virtual filesystem: ' + path);
    this.files.set(key, content);
  }

  read(path: string): string | undefined {
    return this.files.get(VirtualFileSystem.normalize(path));
  }

  exists(path: string): boolean {
    return this.files.has(VirtualFileSystem.normalize(path));
  }

  list(): Array<{ path: string; bytes: number }> {
    return [...this.files.entries()]
      .map(([path, content]) => ({ path, bytes: content.length }))
      .sort((a, b) => a.path.localeCompare(b.path));
  }

  snapshot(): SandboxFiles {
    return Object.fromEntries(this.files.entries());
  }

  restore(files: SandboxFiles): void {
    this.files.clear();
    for (const [path, content] of Object.entries(files)) this.files.set(VirtualFileSystem.normalize(path), content);
  }
}
