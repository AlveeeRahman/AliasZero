import path from "node:path";
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Only for this example inside the AliasZero repo: the client is linked
  // from ../../clients/js, and Turbopack resolves nothing outside its root.
  // An app that installs @aliaszero/client from npm or from the tarball
  // `npm pack` makes doesn't need this file.
  turbopack: { root: path.join(__dirname, "..", "..") },
};

export default nextConfig;
