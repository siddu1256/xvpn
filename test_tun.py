from tun import TUNInterface

tun = TUNInterface("tun0", ip = "10.8.0.2/24")
print("TUN created:", tun.name)



while True:
   tun.read()