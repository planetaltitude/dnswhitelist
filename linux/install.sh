#!/bin/bash
set -e

echo "🔄 Updating system packages..."
sudo apt update
sudo apt install -y curl gnupg apt-transport-https software-properties-common lsb-release

#echo "=============================="
#echo "🚀 Installing Brave Browser..."
#echo "=============================="
## Official Brave install script (automatically handles keys and repo)
#curl -fsS https://dl.brave.com/install.sh | sudo sh
## 1. Install curl if needed
#sudo apt update
#sudo apt install -y curl

# 2. Download Mullvad's signing key
sudo curl -fsSLo /usr/share/keyrings/mullvad-keyring.asc \
  https://repository.mullvad.net/deb/mullvad-keyring.asc

# 3. Add the stable repository
echo "deb [signed-by=/usr/share/keyrings/mullvad-keyring.asc arch=$(dpkg --print-architecture)] https://repository.mullvad.net/deb/stable stable main" \
  | sudo tee /etc/apt/sources.list.d/mullvad.list

# 4. Refresh packages and install
sudo apt update
sudo apt install -y mullvad-vpn


echo "=============================="
echo "🛡️ Installing OpenSnitch..."
echo "=============================="

# Check if OpenSnitch is available in repo
if apt-cache show opensnitch &> /dev/null; then
  echo "✅ Installing OpenSnitch from package repository..."
  sudo apt install -y opensnitch
else
  echo "⚠️ OpenSnitch not available in your repo."

  echo "📥 You need to manually download the following two .deb files:"
  echo "   - opensnitch_<version>_amd64.deb (daemon)"
  echo "   - python3-opensnitch-ui_<version>_all.deb (GUI)"
  echo ""
  echo "Visit: https://github.com/evilsocket/opensnitch/releases"
  echo "Then place both files in this directory and press Enter to continue..."
  read -p "Press Enter once the files are downloaded..."

  if ls opensnitch*.deb &> /dev/null && ls python3-opensnitch-ui*.deb &> /dev/null; then
    echo "📦 Installing downloaded .deb packages..."
    sudo dpkg -i opensnitch*.deb python3-opensnitch-ui*.deb || sudo apt -f install -y
  else
    echo "❌ Required .deb files not found. Skipping OpenSnitch installation."
  fi
fi

# Optional fix for grpcio on Ubuntu 22.04/Mint 21.x
if grep -qE 'Ubuntu 22\.04|Mint 21' /etc/os-release; then
  echo "⚙️ Applying grpcio fix for Ubuntu 22.04 / Mint 21.x..."
  python3 -m pip install --ignore-installed grpcio==1.44.0 || true
fi

# Enable and start OpenSnitch daemon
sudo systemctl enable --now opensnitch || sudo systemctl enable --now opensnitchd || true

# Install github CLI
(type -p wget >/dev/null || (sudo apt update && sudo apt install wget -y)) \
	&& sudo mkdir -p -m 755 /etc/apt/keyrings \
	&& out=$(mktemp) && wget -nv -O$out https://cli.github.com/packages/githubcli-archive-keyring.gpg \
	&& cat $out | sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg > /dev/null \
	&& sudo chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg \
	&& sudo mkdir -p -m 755 /etc/apt/sources.list.d \
	&& echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" | sudo tee /etc/apt/sources.list.d/github-cli.list > /dev/null \
	&& sudo apt update \
	&& sudo apt install gh -y

# install stubby
sudo apt-get install stubby

# install hostapd
sudo apt-get install hostapd

# scapy
sudo apt-get install python3-scapy

# dnsmasq
sudo apt-get install dnsmasq

# miniconda
mkdir -p ~/miniconda3
wget https://repo.anaconda.com/miniconda/Miniconda3-latest-Linux-x86_64.sh -O ~/miniconda3/miniconda.sh
bash ~/miniconda3/miniconda.sh -b -u -p ~/miniconda3
rm ~/miniconda3/miniconda.sh

echo "✅ All installations completed!"
echo ""
echo "Launch apps from your app menu or use:"
echo " - Brave: brave-browser"
echo " - Mullvad VPN: mullvad-vpn"
echo " - OpenSnitch UI: opensnitch-ui"
