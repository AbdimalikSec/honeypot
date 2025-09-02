# Import library dependencies.
import argparse
# Import project python file dependencies. This is the main file to interface with the honeypot with.
from ssh_honeypot import *
from web_honeypot import *
#from dashboard_data_parser import *
#from web_app import *

if __name__ == "__main__":
    # Create parser and add arguments.
    parser = argparse.ArgumentParser() 
    parser.add_argument('-a','--address', type=str, required=True)
    parser.add_argument('-p','--port', type=int, required=True)
    parser.add_argument('-u', '--username', type=str)
    parser.add_argument('-w', '--password', type=str)
    parser.add_argument('-s', '--ssh', action="store_true")
    #parser.add_argument('-t', '--tarpit', action="store_true")
    parser.add_argument('-wh', '--http', action="store_true")
    
    args = parser.parse_args()
    
    # Parse the arguments based on user-supplied argument.
    try:
        if args.ssh:
            print("[-] Running SSH Honeypot...")
            honeypot(args.address, args.port, args.username, args.password)

            if not args.username:
                username = None
            if not args.password:
                password = None    
        elif args.http:
            print('[-] Running HTTP Wordpress Honeypot...')
            if not args.username:
                username = "admin"
            if not args.password:
                password = "password"  
            print(f"port {args.port} username: {args.username } password : {args.password}")
            run_app(args.port, args.username, args.password)
            #if args.nocountry:
                #pass_country_status(True)
            
        else:
            print("[!] You can only choose SSH (-s) (-ssh) or HTTP (-h) (-http) when running script.")
    except KeyboardInterrupt:
        print("\nProgram exited.")


# now we have honenpy running with two diff honeypy one shh honeypoy and one web honeypoy
