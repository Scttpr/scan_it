{
  description = "scanit - lean IT/OT infrastructure mapping";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            # Go toolchain
            go
            gopls
            golangci-lint
            govulncheck
            # Third-party notices (scripts/third-party-notices.sh)
            go-licenses
            # API contract
            buf
            protoc-gen-go
            protoc-gen-connect-go
            # Database
            postgresql_18
            sqlc
            goose
            # UI
            nodejs_24
            pnpm
            # Engines driven by the collector
            nmap
            # Misc
            gnumake
            # Linters for docs, workflows and deployment files
            actionlint
            shellcheck
            hadolint
            yamllint
            markdownlint-cli2
          ];
          # readonly: a build never rewrites go.mod. To add a dependency:
          #   GOFLAGS=-mod=mod go get <pkg>@<version> && GOFLAGS=-mod=mod go mod tidy
          shellHook = ''
            export GOFLAGS=-mod=readonly
            export CGO_ENABLED=0
          '';
        };
      });
    };
}
