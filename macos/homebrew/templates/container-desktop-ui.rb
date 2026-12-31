cask "container-desktop-ui" do
  arch arm: "arm64", intel: "x64"

  version "@VERSION@"
  sha256 arm:   "@SHA256_ARM64@",
         intel: "@SHA256_X64@"

  url "https://github.com/@REPO@/releases/download/@TAG@/ContainerDesktop-#{version}-macos-#{arch}-ui.dmg"
  name "Container Desktop"
  desc "Desktop for containers on Docker Desktop, Rancher Desktop, Colima or OrbStack"
  homepage "https://github.com/@REPO@"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
  conflicts_with cask: "container-desktop-full"
  depends_on macos: :ventura

  app "Container Desktop.app"

  uninstall quit: "dev.qxsch.containerdesktop"

  zap trash: [
    "~/Library/Application Support/dev.qxsch.containerdesktop",
    "~/Library/Caches/dev.qxsch.containerdesktop",
    "~/Library/Saved Application State/dev.qxsch.containerdesktop.savedState",
    "~/Library/WebKit/dev.qxsch.containerdesktop",
  ]
end
