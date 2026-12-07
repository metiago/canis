# Publishing the CANIS Java client

The `CANIS Java Client Release` workflow publishes `io.canis:client` to
[GitHub Packages](https://github.com/metiago/canis-client/packages/2344030). It
uses the Maven repository `https://maven.pkg.github.com/metiago/canis-client`.

## Configure the publisher

In the `metiago/canis` Actions settings, set the `CANIS_PACKAGES_USERNAME` repository
variable to the publishing account and set `CANIS_PACKAGES_TOKEN` to that account's
classic personal access token. The account needs write access to the destination
repository, and the token needs `read:packages` and `write:packages`. The workflow uses
the token to check existing versions and authenticate Maven to `metiago/canis-client`.

## Release from a client tag

1. Prepare a reviewed commit on `develop`. Set the artifact version in `client/pom.xml`
   and the managed `canis.client.version` in the root POM to the same release version.
   Record compatibility for that version in the [versioning guide](versioning.md).
2. Verify the full reactor with Java 25 and `mvn clean verify`. Push the matching
   annotated client tag. For the future `2.0.0` release, the commands are

   ```sh
   git tag -a client-v2.0.0 -m "CANIS Java client 2.0.0"
   git push origin refs/tags/client-v2.0.0
   gh workflow run release-client.yml --ref client-v2.0.0
   ```

3. Check that the workflow succeeded and that the new version appears in
   [GitHub Packages](https://github.com/metiago/canis-client/packages/2344030).
   Resolve the new version from a separate Maven project. Advance the client to
   its next `-SNAPSHOT` version in both source POM declarations on `develop`.

The workflow rejects snapshots, mismatched tags, and versions already listed in
GitHub Packages. The same Maven lifecycle builds, checks formatting, tests, and
deploys the client from `client/pom.xml`. Maven reads the checked-out parent for the
build and deploys the flattened client POM. The published package has no parent POM
dependency. A client release publishes a Maven package; server releases are listed
on the main repository's GitHub Releases page.

## Resolve a published version

Use a classic personal access token with `read:packages` and access to the package.
Configure the following in `~/.m2/settings.xml` and make the account name and token
available as environment variables. The `github` server ID matches the repository
ID used for downloads and uploads.

```xml
<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">
  <servers>
    <server>
      <id>github</id>
      <username>${env.CANIS_PACKAGES_USERNAME}</username>
      <password>${env.CANIS_PACKAGES_TOKEN}</password>
    </server>
  </servers>
  <profiles>
    <profile>
      <id>canis-packages</id>
      <repositories>
        <repository>
          <id>github</id>
          <url>https://maven.pkg.github.com/metiago/canis-client</url>
        </repository>
      </repositories>
    </profile>
  </profiles>
  <activeProfiles>
    <activeProfile>canis-packages</activeProfile>
  </activeProfiles>
</settings>
```

Select a published version that matches the server listed in the
[compatibility guide](versioning.md). For the current development client, follow
the [local build instructions](client-package.md#development-dependency).
