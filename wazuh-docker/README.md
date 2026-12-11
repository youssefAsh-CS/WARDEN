# Wazuh Docker Custom Overlay

WARDEN-specific configuration changes for Wazuh Docker single-node.

## Upstream version
- Wazuh version: 4.14.11
- Stage: rc2
- Upstream revision: 5eb6bcd01bd1b231f391d20634a3e34b443090e2

## Included customizations
- Enable JSON archive logging in wazuh_manager.conf.
- Use a custom certificate-generator image.
- Add Dockerfile.certs to install findutils.
- Provide wazuh.example.yml with a password placeholder.
- Include certificate-generator configuration and certs.yml.

## Apply and build
Copy these files into the matching paths of the upstream Wazuh Docker
repository at the version/revision listed above.

From the upstream single-node directory, build the custom image:

    docker build -f Dockerfile.certs -t warden-certs-generator:0.0.5 .

Then generate certificates:

    docker compose -f generate-indexer-certs.yml run --rm generator

## Security
Do not commit .env files, real passwords, private keys, generated
certificates, or runtime data.
