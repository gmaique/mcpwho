# Homebrew formula for the released binaries. Install with:
#
#   brew tap gmaique/mcpwho https://github.com/gmaique/mcpwho
#   brew trust gmaique/mcpwho   # Homebrew 7 and later
#   brew install mcpwho
#
# On a new release, change `version` and the four checksums, which are in the
# release's checksums.txt.
class Mcpwho < Formula
  desc "Small MCP gateway: Google sign-in, tool policy, credential pools, audit log"
  homepage "https://github.com/gmaique/mcpwho"
  version "0.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_arm64.tar.gz"
      sha256 "308f8fd2842c441932765c54313fff65f7d708c8e81b7b716687376bb7ed6518"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_darwin_amd64.tar.gz"
      sha256 "11e7b02ab22a6970ef0ac6e8ae4a666312db629e7ba7beb3579455e2e05d6266"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_arm64.tar.gz"
      sha256 "3868bc9595f9ac916d3ce41d4908da4a093cdd4aa5b69151f394b580704c3ca8"
    end
    on_intel do
      url "https://github.com/gmaique/mcpwho/releases/download/v#{version}/mcpwho_#{version}_linux_amd64.tar.gz"
      sha256 "ac4891fd9a464881a22e7a005220b8e815e746f4e96ac923ea54281fafb2dabf"
    end
  end

  def install
    bin.install "mcpwho"
    pkgshare.install "mcpwho.example.yaml", "examples"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpwho version")
  end
end
