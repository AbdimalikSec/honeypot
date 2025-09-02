
# libraries
import logging
from logging.handlers import RotatingFileHandler
import paramiko
import threading
import socket
#import time
#from pathlib import Path

# constants
logging_format = logging.Formatter('%(message)s')
SSH_BANNER = "SSH-2.0-MySSHServer_1.0"

#host_key = 'server.key'
host_key = paramiko.RSAKey(filename='server.key')

# loggers & logging files

funnel_logger = logging.getLogger("funnellogger")  # capture username, passwords and ip add
funnel_logger.setLevel(logging.INFO)
funnel_handler = RotatingFileHandler("auditing.log", maxBytes=2000, backupCount=5) #provides options of format
# and where we gonna log to 
funnel_handler.setFormatter(logging_format)
funnel_logger.addHandler(funnel_handler)

creds_logger = logging.getLogger("funnellogger")  # capture username, passwords and ip add
creds_logger.setLevel(logging.INFO)
creds_handler = RotatingFileHandler("cmd_auditing.log", maxBytes=2000, backupCount=5) #provides options of format
# and where we gonna log to 
creds_handler.setFormatter(logging_format)
creds_logger.addHandler(creds_handler)

# emulate shell

def emulated_shell(channel, client_ip):
    channel.send(b'corporate-jumbox$')
    command = b""
    while True:
        char = channel.recv(1)
        channel.send(char)
        if not char:
            channel.close()
            break  # important: stop the loop after closing
        command += char

        if char == b'\r':
            if command.strip() == b'exit':
                response = b'\n goodbye \n'
                channel.send(response)
                channel.close()
                break
            elif command.strip() == b'pwd':
                response = b'\n' +b'\\usr\\local' + b'\r\n'
                creds_logger.info(f"command {command.strip()}" + "executed by  " + f'{client_ip}')
            elif command.strip() == b'whoami':
                response = b"\n" + b"corpuser1" + b"\r\n"
                creds_logger.info(f"command {command.strip()}" + "executed by  " + f'{client_ip}')
            elif command.strip() ==  b'ls':
                response = b'\n' + b"jumbox1.conf" + b'\r\n'
                creds_logger.info(f"command {command.strip()}" + "executed by  " + f'{client_ip}')
            elif command.strip() == b'cat jumbox1.conf':
                response = b'\n' + b"go to debo.com" + b"\r\n"
                creds_logger.info(f"command {command.strip()}" + "executed by  " + f'{client_ip}')
            else:
                response = b"\n" + bytes(command.strip()) + b"\r\n"
                creds_logger.info(f"command {command.strip()}" + "executed by  " + f'{client_ip}')
            channel.send(response)
            channel.send(b'corparate-jumbox2$')
            command = b""




# ssh server + socket

# SSH Server Class. This establishes the options for the SSH server.
class Server(paramiko.ServerInterface):
    def __init__(self, client_ip, input_username=None, input_password=None):
        self.event = threading.Event()
        self.client_ip = client_ip
        self.input_username = input_username
        self.input_password = input_password

    def check_channel_request(self, kind, chanid: int) -> int:
          if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
    
    def get_allowed_auths(self,username):
        return "password"

    def check_auth_password(self, username, password):
        funnel_logger.info(f'Client {self.client_ip} attempted connection with ' + f'username: {username}, ' + f'password: {password}')
        creds_logger.info(f'{self.client_ip}, {username}, {password}')
        if self.input_username is not None and self.input_password is not None:
            if username == self.input_username and password == self.input_password:
                return paramiko.AUTH_SUCCESSFUL
            else:
                return paramiko.AUTH_FAILED
        else:
            return paramiko.AUTH_SUCCESSFUL
        
    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        command = str(command)
        return True    


def client_handle(client, addr, username, password):
    client_ip = addr[0]
    print(f"{client_ip} connected to the server.")
    try:
        transport = paramiko.Transport(client)
        transport.local_version = SSH_BANNER

        # Creates an instance of the SSH server, adds the host key to prove its identity, starts SSH server.
        server = Server(client_ip=client_ip, input_username=username, input_password=password)
        transport.add_server_key(host_key)
        transport.start_server(server=server)

        # Establishes an encrypted tunnel for bidirectional communication between the client and server.
        channel = transport.accept(100)

        if channel is None:
            print("No channel was opened.")

        standard_banner = "Welcome to Ubuntu 22.04 LTS (stager)!\r\n\r\n"

        channel.send(standard_banner)
        # Send channel connection to emulated shell for interpretation.
        emulated_shell(channel, client_ip=client_ip)
       
    except Exception as error:
        print(error)
        print("!!! Exception !!!")
     # Once session has completed, close the transport connection.
    finally:
        try:
            transport.close()
        except Exception:
            pass
        client.close()

# provition ssh-based honeypot

def honeypot(address, port, username, password):
    
    # Open a new socket using TCP, bind to port.
    socks = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    socks.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    socks.bind((address, port))

    # Can handle 100 concurrent connections.
    socks.listen(100)
    print(f"SSH server is listening on port {port}.")

    while True: 
        try:
            # Accept connection from client and address.
            client, addr = socks.accept()
            # Start a new thread to handle the client connection.
            ssh_honeypot_thread = threading.Thread(target=client_handle, args=(client, addr, username, password))
            ssh_honeypot_thread.start()

        except Exception as error:
            # Generic catch all exception error code.
            print("!!! Exception - Could not open new client connection !!!")
            print(error)

if __name__ == "__main__":
    honeypot("127.0.0.1", 2224, username=None , password=None)



