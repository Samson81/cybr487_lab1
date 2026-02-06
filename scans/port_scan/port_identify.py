"""Identification of services running on a port
"""
import re

def identify(data: bytes) -> str | None:
    """Attempts to identify a service running on a port based on what it returns.

    Services that can be detected:
    - SSH (Any that follow RFC 4253 and those that don't)
    - FTP (vsFTPd, FileZilla and others)
    - HTTP
    - Telnet (Only inetutils version)
    - MySQL (Most likely only MariaDB)
    - SMTP

    Args:
        data (bytes): The data returned from the socket connection
    
    Returns:
        (str | None): The identifying information of the service, or None if no regex exists for the service
    """
    match data:
        case _ if (ssh := re.match(rb"^SSH-(?P<sshver>[\d.]+)-(?P<service>.+)_(?P<version>[^\s]+\d)\s?(?P<comment>.*)?\r\n", data)): # SSH check
            service = ssh.group("service").decode()
            version = ssh.group("version").decode()
            sshver = ssh.group("sshver").decode()
            if ssh.group("comment"):
                comment = f"({ssh.group("comment").decode()}) "
            else:
                comment = ""
            return f"{service} {version} {comment}(SSH v{sshver}) (Confidence: 99%)"


        case _ if (ssh := re.match(rb".*(?P<service>(SSH|ssh)).*\r\n", data)): # Base SSH banner check, can be spoofed
            service = ssh.group.decode()
            return f"{service} (Confidence: Low)"

        case _ if (ftp := re.match(rb"^220[- ](?:\((?P<service>(vsFTPd))\s(?P<version>.+)\))\r\n", data)): # Check for vsFTPd
            service = ftp.group("service")
            version = ftp.group("version")
            return f"{service.decode()} {version.decode()} (Confidence: 99%)"

        case _ if (ftp := re.match(rb"220[- ](?P<service>FileZilla) Server (?P<version>.+)\r\n220[- ].*https://filezilla-project.org/\r\n", data)): # Check for FileZilla
            service = ftp.group("service")
            version = ftp.group("version")
            return f"{service.decode()} {version.decode()} (Confidence: 99%)"

        case _ if (ftp := re.match(rb"220[- ].*(?P<service>(ftp|FTP)).*\r\n", data)): # Base FTP banner check, can be spoofed
            service = ftp.group("service")
            return f"{service.decode()} (Confidence: Low)"

        case _ if (http := re.match(rb"^HTTP/\d+\.\d+ \d{3}[\s\S]*?Server:\s(?P<service>.+?)/(?P<version>\d+(?:\.\d+)+)(?:\s\(?(?P<os>.+?)\)?\r\n)?", data)): # HTTP server
            service = http.group("service").decode()
            version = http.group("version").decode()
            if http.group("os"):
                os = "(" + http.group("os").decode() + ")"
            else:
                os = ""
            return f"{service} {version} {os} (Confidence: 90%)"
        
        case _ if (telnet := re.match(rb"\xff\xfd\x18\xff\xfd \xff\xfd\#\xff\xfd'\xff\xfd\$", data)): # Telnet
            return "telnetd (Linux) (Confidence: 99%)"

        case _ if (mysql := re.match(rb".\x00\x00\x00\xff.{2}Host.*is not allowed to connect to this (?P<service>.+) server", data)): # MySQL database
            service = mysql.group("service").decode()
            return f"{service} (Confidence: 90%)"

        case _ if (smtp := re.match(rb"220[- ].*?(?P<hostname>.+\..+)?\s(?P<service>.*(SMTP|smtp)\s.*)\r\n", data)): # SMTP Server
            service = smtp.group("service").decode()
            if smtp.group("hostname"):
                hostname = "\tHostname: " + smtp.group("hostname").decode()
            else:
                hostname = ""
            return f"{service}{hostname} (Confidence: 90%)"
        case _:
            return