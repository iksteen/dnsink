# frozen_string_literal: true

# dnsink for macOS, built from source.
#
# This repository is itself the tap: Homebrew reads formulae from a tap's
# HomebrewFormula/. A local path to a clone works in place of the URL:
#
#   brew tap iksteen/dnsink https://github.com/iksteen/dnsink
#   brew install iksteen/dnsink/dnsink
class Dnsink < Formula
  desc "Caching, recursive DNS resolver for your own network"
  homepage "https://github.com/iksteen/dnsink"
  # The latest release; release.sh updates the tag.
  url "https://github.com/iksteen/dnsink.git", tag: "v0.3.1"
  license "MIT"
  # With --HEAD, what's on `main`: the tap's own clone, so the formula and the
  # source always match, and `brew update` brings in both.
  head "file://#{File.expand_path("..", __dir__)}", using: :git, branch: "main"

  depends_on "rust" => :build
  # On Linux use dist/dnsink.service: it sandboxes dnsink, and a service
  # from Homebrew would have to run as root to bind port 53.
  depends_on :macos

  def install
    system "cargo", "install", *std_cargo_args

    libexec.install "dist/macos-setup.sh"
    (bin/"dnsink-setup").write <<~SH
      #!/bin/sh
      exec "#{opt_libexec}/macos-setup.sh" "#{var}/dnsink" "#{var}/log/dnsink"
    SH
    chmod 0755, bin/"dnsink-setup"

    # pkgetc keeps a config that was edited, and puts a changed default next
    # to it as dnsink.toml.default.
    (buildpath/"dnsink.toml").write <<~TOML
      # dnsink configuration. Every setting and its default is described in
      #   #{opt_prefix}/share/doc/dnsink/dnsink.example.toml
      # Changes to this file apply at once, except for [cache], [recursor],
      # [dnssec] and listeners, which need a restart.

      [cache]
      dir = "#{var}/dnsink"

      [access]
      # Add "100.64.0.0/10" to serve Tailscale clients.
      allow = ["private"]

      [overrides.names]
      # "nas.home.lan" = "192.168.1.10"
      # "*.dev.home.lan" = "192.168.1.40"
      # "??.ads.example" = "nxdomain"
    TOML
    pkgetc.install "dnsink.toml"
    doc.install "README.md", "dnsink.example.toml"

    (var/"dnsink").mkpath
    (var/"log/dnsink").mkpath
  end

  service do
    run [opt_bin/"dnsink", "-c", etc/"dnsink/dnsink.toml"]
    # Restart after a crash or an error, not after a clean exit.
    keep_alive successful_exit: false
    # Time to write out the disk cache.
    stop_timeout 20
    # Anything else throttles the daemon's CPU and I/O.
    process_type :interactive
    environment_variables NO_COLOR: "1"
    log_path var/"log/dnsink/dnsink.log"
    error_log_path var/"log/dnsink/dnsink.log"
  end

  def caveats
    <<~EOS
      Config:
        #{pkgetc}/dnsink.toml

      To run dnsink for your network, from boot and as an unprivileged
      account, create that account once and start the service:
        sudo dnsink-setup
        sudo brew services start dnsink --sudo-service-user _dnsink

      Always pass --sudo-service-user: without it, dnsink runs as root.

      Logs:
        #{var}/log/dnsink/dnsink.log
    EOS
  end

  test do
    port = free_port
    (testpath/"dnsink.toml").write <<~TOML
      [server]
      listen = ["127.0.0.1:#{port}"]
      [overrides.names]
      "nas.home.lan" = "192.168.1.10"
    TOML
    system bin/"dnsink", "-c", testpath/"dnsink.toml", "--check"
    # The installed config too, which is the one the service runs with.
    system bin/"dnsink", "-c", pkgetc/"dnsink.toml", "--check"

    pid = spawn bin/"dnsink", "-c", testpath/"dnsink.toml"
    begin
      sleep 2
      answer = shell_output("dig @127.0.0.1 -p #{port} +short nas.home.lan")
      assert_equal "192.168.1.10", answer.strip
    ensure
      Process.kill "TERM", pid
      Process.wait pid
    end
  end
end
