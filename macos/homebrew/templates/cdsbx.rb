class Cdsbx < Formula
  desc "Linux microVM sandboxes on Apple's Virtualization framework"
  homepage "https://github.com/@REPO@"
  url "https://github.com/@REPO@/releases/download/@TAG@/cdsbx-@VERSION@-macos-arm64.tar.gz"
  sha256 "@SHA256_CDSBX@"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  depends_on arch: :arm64
  depends_on macos: :sonoma

  def install
    # cdsbx finds its runtime next to its executable, so both stay together in libexec.
    libexec.install "cdsbx", "cdsbx-runtime"
    bin.write_exec_script libexec/"cdsbx"
    prefix.install "licenses"
  end

  def caveats
    <<~EOS
      Sandboxes, templates and keys live in ~/Library/Application Support/cdsbx (or $CDSBX_HOME).
      Check the runtime with: cdsbx doctor
    EOS
  end

  test do
    assert_match "Virtualization framework", shell_output("#{bin}/cdsbx --help")
  end
end
