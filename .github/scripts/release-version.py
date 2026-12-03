import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


MAVEN = {"m": "http://maven.apache.org/POM/4.0.0"}
NUMBER = r"(?:0|[1-9][0-9]*)"
RELEASE_VERSION = rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?:alpha|beta|rc)\.{NUMBER})?"


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


component = sys.argv[1]
parent = ET.parse("pom.xml").getroot()
if component == "server":
    version = parent.findtext("m:version", namespaces=MAVEN)
    server = ET.parse("server/pom.xml").getroot()
    server_parent = server.findtext("m:parent/m:version", namespaces=MAVEN)
    if server.find("m:version", MAVEN) is not None or server_parent != version:
        sys.exit("The server must inherit the root POM version.")
    prefix = "v"
elif component == "client":
    client = ET.parse("client/pom.xml").getroot()
    version = client.findtext("m:version", namespaces=MAVEN)
    if version != parent.findtext("m:properties/m:canis.client.version", namespaces=MAVEN):
        sys.exit("The parent canis.client.version must match client/pom.xml.")
    prefix = "client-v"
else:
    sys.exit(f"Unknown component: {component}")

if not version or not re.fullmatch(RELEASE_VERSION, version):
    sys.exit(f"Expected a stable, alpha, beta, or rc {component} version, got {version!r}.")

tag_ref = f"refs/tags/{prefix}{version}"
if os.environ.get("GITHUB_REF") != tag_ref:
    sys.exit(f"Select the existing tag {tag_ref} when dispatching this workflow.")
if git("rev-parse", "HEAD") != git("rev-parse", f"{tag_ref}^{{commit}}") or git("status", "--porcelain"):
    sys.exit("The checkout must be clean and match the selected tag.")

print(version)
