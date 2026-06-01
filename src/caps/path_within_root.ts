export function path_within_root(path: string, root: string): boolean {
  if (path === "" || root === "") {
    return false;
  }
  const np: string = normalizePath(path);
  const nr: string = normalizePath(root);
  if (nr === "/") {
    return np.startsWith("/");
  }
  return np === nr || np.startsWith(nr + "/");
}

function normalizePath(p: string): string {
  const absolute: boolean = p.startsWith("/");
  const segments: string[] = p.split("/");
  const kept: string[] = [];
  for (const seg of segments) {
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (kept.length > 0 && kept[kept.length - 1] !== "..") {
        kept.pop();
      } else if (!absolute) {
        kept.push("..");
      }
      // absolute with nothing to pop: drop (cannot rise above "/")
      continue;
    }
    kept.push(seg);
  }
  const joined: string = kept.join("/");
  if (absolute) {
    return "/" + joined;
  }
  return joined === "" ? "." : joined;
}