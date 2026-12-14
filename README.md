                                                                                                                              
┌──(kali㉿kali)-[~]
└─$ trivy image --timeout 15m --offline-scan nginx:1.19.6
2026-12-14T04:18:37-05:00       INFO    [vuln] Vulnerability scanning is enabled
2026-12-14T04:18:37-05:00       INFO    [secret] Secret scanning is enabled
2026-12-14T04:18:37-05:00       INFO    [secret] If your scanning is slow, please try '--scanners vuln' to disable secret scanning
2026-12-14T04:18:37-05:00       INFO    [secret] Please see https://trivy.dev/docs/dev/guide/scanner/secret#recommendation for faster secret detection
2026-12-14T04:19:14-05:00       INFO    [javadb] Downloading Java DB...
2026-12-14T04:19:14-05:00       INFO    [javadb] Downloading artifact...        repo="mirror.gcr.io/aquasec/trivy-java-db:1"
2.98 MiB / 968.83 MiB [>_________________________________________________________________________________] 0.31% 59.27 KiB p/s 52s
2026-12-14T04:20:08-05:00       FATAL   Fatal error     run error: image scan error: scan error: scan failed: failed analysis: analyze error: pipeline error: failed to analyze layer (sha256:4cbb728cd30213f3443cb8669a82813818f51410c0f1977184973ab29a085acf): post analysis error: post analysis error: Unable to initialize the Java DB: Java DB update failed: OCI artifact error: failed to download Java DB: failed to download artifact from mirror.gcr.io/aquasec/trivy-java-db:1: oci download error: copy error: read tcp 192.168.50.136:53736->142.251.127.82:443: read: connection reset by peer
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --skip-db-update --skip-java-db-update --offline-scan nginx:1.19.6

2026-12-14T04:20:42-05:00       INFO    [vuln] Vulnerability scanning is enabled
2026-12-14T04:20:42-05:00       INFO    [secret] Secret scanning is enabled
2026-12-14T04:20:42-05:00       INFO    [secret] If your scanning is slow, please try '--scanners vuln' to disable secret scanning
2026-12-14T04:20:42-05:00       INFO    [secret] Please see https://trivy.dev/docs/dev/guide/scanner/secret#recommendation for faster secret detection
2026-12-14T04:21:15-05:00       FATAL   Fatal error     run error: image scan error: scan error: scan failed: failed analysis: analyze error: pipeline error: failed to analyze layer (sha256:4cbb728cd30213f3443cb8669a82813818f51410c0f1977184973ab29a085acf): walk error: failed to extract the archive: read tcp 192.168.50.136:40936->18.239.18.54:443: read: connection reset by peer
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ docker pull docker.io/library/nginx:1.19.6

Emulate Docker CLI using podman. Create /etc/containers/nodocker to quiet msg.
Trying to pull docker.io/library/nginx:1.19.6...
Getting image source signatures
Copying blob 410ff9d97480 skipped: already exists  
Copying blob 66e650438339 skipped: already exists  
Copying blob d0d9e9ea897e skipped: already exists  
Copying blob 76a3dfe4406b skipped: already exists  
Copying blob 45b42c59be33 skipped: already exists  
Copying config 298ec0e287 done   | 
Writing manifest to image destination
298ec0e28760b8eb1aad79711dc29c19041c61d7cf342dd1f445e91f30500549
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --clear-cache --skip-db-update --skip-java-db-update --offline-scan nginx:1.19.6
2026-12-14T04:21:59-05:00       ERROR   "--clear-cache" was removed. Use "trivy clean --scan-cache" instead
2026-12-14T04:21:59-05:00       FATAL   Fatal error     flag error: unable to parse flags: unable to parse flag: removed flag ("--clear-cache")
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy clean --scan-cache
2026-12-14T04:24:07-05:00       INFO    Removing scan cache...
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ podman save -o nginx.tar docker.io/library/nginx:1.19.6
Copying blob 9eb82f04c782 done   | 
Copying blob 4cbb728cd302 done   | 
Copying blob c20672db3628 done   | 
Copying blob ae1f545e4c08 done   | 
Copying blob d9eb91d66e2a done   | 
Copying config 298ec0e287 done   | 
Writing manifest to image destination
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --input nginx.tar --skip-db-update --skip-java-db-update --offline-scan --scanners vuln
2026-12-14T04:25:26-05:00       INFO    [vuln] Vulnerability scanning is enabled
2026-12-14T04:25:27-05:00       ERROR   [javadb] The first run cannot skip downloading Java DB
2026-12-14T04:25:27-05:00       FATAL   Fatal error     run error: image scan error: scan error: scan failed: failed analysis: analyze error: pipeline error: failed to analyze layer (sha256:4cbb728cd30213f3443cb8669a82813818f51410c0f1977184973ab29a085acf): post analysis error: post analysis error: Unable to initialize the Java DB: Java DB update failed: '--skip-java-db-update' cannot be specified on the first run
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ rm nginx.tar 
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ systemctl --user enable --now podman.socket
Created symlink '/home/kali/.config/systemd/user/sockets.target.wants/podman.socket' → '/usr/lib/systemd/user/podman.socket'.
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --image-src podman --pkg-types os --skip-db-update --offline-scan --scanners vuln docker.io/library/nginx:1.19.6
