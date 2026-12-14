 # Trivy                                                                                                                             
┌──(kali㉿kali)-[~]
└─$ trivy image --timeout 15m --offline-scan nginx:1.19.6
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --skip-db-update --skip-java-db-update --offline-scan nginx:1.19.6
                                                                                                                    
┌──(kali㉿kali)-[~]
└─$ docker pull docker.io/library/nginx:1.19.6
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --clear-cache --skip-db-update --skip-java-db-update --offline-scan nginx:1.19.6
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy clean --scan-cache
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ podman save -o nginx.tar docker.io/library/nginx:1.19.6
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --input nginx.tar --skip-db-update --skip-java-db-update --offline-scan --scanners vuln
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ rm nginx.tar 
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ systemctl --user enable --now podman.socket
Created symlink '/home/kali/.config/systemd/user/sockets.target.wants/podman.socket' → '/usr/lib/systemd/user/podman.socket'.
                                                                                                                                  
┌──(kali㉿kali)-[~]
└─$ trivy image --image-src podman --pkg-types os --skip-db-update --offline-scan --scanners vuln docker.io/library/nginx:1.19.6
