#!/usr/bin/fish

set IFACE "wlan0"
set SSID $argv[2]
set GATEWAY "192.168.12.1"

if test "$argv[1]" = "--start"
    echo "[*] Starting Open Captive Portal Hotspot ($SSID)..."
    
    # 1. Kill any running services + clean up
    sudo killall dnsmasq hostapd 2>/dev/null; sleep 1

    # 2. Disable IPv6 on the interface to prevent DNS leaks
    sudo sysctl -w net.ipv6.conf.$IFACE.disable_ipv6=1 > /dev/null

    # 3. Take interface away from NetworkManager
    # Use unmanaged state instead of disconnect to avoid "sticky" disconnect
    sudo nmcli device set $IFACE managed no
    sleep 1

    # 4. Configure interface manually
    sudo rfkill unblock wifi
    sudo ip link set dev $IFACE down
    sudo ip addr flush dev $IFACE
    sudo ip link set dev $IFACE up
    sudo ip addr add $GATEWAY/24 dev $IFACE

    # 5. Verify the IP stuck
    set IP_CHECK (ip addr show dev $IFACE | grep -c "$GATEWAY")
    if test "$IP_CHECK" -eq 0
        echo "[!] WARNING: IP was not set! Retrying..."
        sleep 2
        sudo ip addr flush dev $IFACE
        sudo ip addr add $GATEWAY/24 dev $IFACE
        set IP_CHECK (ip addr show dev $IFACE | grep -c "$GATEWAY")
        if test "$IP_CHECK" -eq 0
            echo "[!] FATAL: Cannot set IP on $IFACE."
            exit 1
        end
    end
    echo "[+] IP confirmed: $GATEWAY/24 on $IFACE"

    # 6. Prepare logging (create as current user)
    rm -f /tmp/dnsmasq.log
    touch /tmp/dnsmasq.log
    chmod 666 /tmp/dnsmasq.log

    # 7. Configure dnsmasq for Captive Portal (Wildcard DNS + Passthrough)
    echo "interface=$IFACE
bind-interfaces
local=/attendance.portal/
server=8.8.8.8
server=1.1.1.1
log-facility=/tmp/dnsmasq.log
dhcp-range=192.168.12.10,192.168.12.100,12h
dhcp-option=3,$GATEWAY
dhcp-option=6,$GATEWAY
address=/attendance.portal/$GATEWAY
address=/connectivitycheck.gstatic.com/$GATEWAY
address=/clients3.google.com/$GATEWAY
address=/captive.apple.com/$GATEWAY
address=/oversea-nebula-in.heytapmobi.com/$GATEWAY
address=/connect.rom.miui.com/$GATEWAY
address=/conncheck.coloros.com/$GATEWAY
address=/connectivitycheck.platform.hicloud.com/$GATEWAY" | sudo tee /tmp/cp_dnsmasq.conf > /dev/null

    # 8. Configure hostapd for Open network
    echo "interface=$IFACE
ssid=$SSID
hw_mode=g
channel=6
auth_algs=1
wpa=0" | sudo tee /tmp/cp_hostapd.conf > /dev/null

    # 9. Start dnsmasq
    sudo dnsmasq -C /tmp/cp_dnsmasq.conf -x /tmp/cp_dnsmasq.pid
    sleep 1

    # Check if dnsmasq actually started
    if test -f /tmp/cp_dnsmasq.pid
        echo "[+] dnsmasq running (PID: "(cat /tmp/cp_dnsmasq.pid)")"
    else
        echo "[!] dnsmasq failed to start. Fallback config..."
        # Remove filter-rr if it caused failure (older dnsmasq)
        sudo sed -i '/filter-rr=65/d' /tmp/cp_dnsmasq.conf
        sudo dnsmasq -C /tmp/cp_dnsmasq.conf -x /tmp/cp_dnsmasq.pid
    end

    # 10. Start hostapd
    sudo hostapd -B /tmp/cp_hostapd.conf -P /tmp/cp_hostapd.pid
    sleep 2

    # 11. Re-confirm IP after hostapd start
    set IP_CHECK (ip addr show dev $IFACE | grep -c "$GATEWAY")
    if test "$IP_CHECK" -eq 0
        echo "[!] IP was cleared after hostapd start. Re-applying..."
        sudo ip addr add $GATEWAY/24 dev $IFACE
    end

    # 12. Routing and DNS Interception
    sudo sysctl -w net.ipv4.ip_forward=1 > /dev/null
    
    # Block DNS-over-TLS (port 853) - Simple DROP to force fallback to port 53
    sudo iptables -I INPUT -i $IFACE -p tcp --dport 853 -j DROP
    sudo iptables -I INPUT -i $IFACE -p udp --dport 853 -j DROP

    # Redirect ALL outbound DNS (port 53) to local dnsmasq
    sudo iptables -t nat -I PREROUTING -i $IFACE -p udp --dport 53 -j DNAT --to-destination $GATEWAY:53
    sudo iptables -t nat -I PREROUTING -i $IFACE -p tcp --dport 53 -j DNAT --to-destination $GATEWAY:53

    # Block common DoH endpoints (prevent HTTPS DNS bypass)
    sudo iptables -I FORWARD -i $IFACE -d 8.8.8.8 -p tcp --dport 443 -j DROP
    sudo iptables -I FORWARD -i $IFACE -d 8.8.4.4 -p tcp --dport 443 -j DROP
    sudo iptables -I FORWARD -i $IFACE -d 1.1.1.1 -p tcp --dport 443 -j DROP
    sudo iptables -I FORWARD -i $IFACE -d 1.0.0.1 -p tcp --dport 443 -j DROP
    
    # Automatically find the active internet interface (e.g., eth0, wlo1)
    set EXT_IFACE (ip route | grep default | grep -v $IFACE | awk '{print $5}' | head -n1)
    if test -n "$EXT_IFACE"
        echo "[+] Internet interface detected: $EXT_IFACE. Enabling passthrough..."
        sudo iptables -t nat -I POSTROUTING -o $EXT_IFACE -j MASQUERADE
        sudo iptables -I FORWARD -i $IFACE -o $EXT_IFACE -j ACCEPT
        sudo iptables -I FORWARD -i $EXT_IFACE -o $IFACE -m state --state RELATED,ESTABLISHED -j ACCEPT
        
        # UNIVERSAL CAPTIVE PORTAL TRIGGER: 
        # Intercept ALL port 80 (HTTP) traffic. All OS connectivity checks run on port 80.
        sudo iptables -t nat -I PREROUTING -i $IFACE -p tcp --dport 80 -j DNAT --to-destination $GATEWAY:80

        # Save interface name for cleanup
        echo $EXT_IFACE > /tmp/cp_ext_iface.txt
    else
        echo "[!] No internet interface found. Running fully offline."
        sudo iptables -I FORWARD -i $IFACE -j DROP
    end

    echo "[+] Hotspot is running. DNS interception active."
    echo "[+] Redirecting to https://attendance.portal/"

else if test "$argv[1]" = "--stop"
    echo "[*] Stopping Hotspot and restoring NetworkManager..."
    
    # 1. Kill services
    if test -f /tmp/cp_dnsmasq.pid
        sudo kill (cat /tmp/cp_dnsmasq.pid) 2>/dev/null
    end
    if test -f /tmp/cp_hostapd.pid
        sudo kill (cat /tmp/cp_hostapd.pid) 2>/dev/null
    end
    sudo killall dnsmasq hostapd 2>/dev/null
    sleep 1

    # 2. Cleanup iptables
    sudo iptables -D INPUT -i $IFACE -p tcp --dport 853 -j DROP 2>/dev/null
    sudo iptables -D INPUT -i $IFACE -p udp --dport 853 -j DROP 2>/dev/null
    sudo iptables -t nat -D PREROUTING -i $IFACE -p udp --dport 53 -j DNAT --to-destination $GATEWAY:53 2>/dev/null
    sudo iptables -t nat -D PREROUTING -i $IFACE -p tcp --dport 53 -j DNAT --to-destination $GATEWAY:53 2>/dev/null
    sudo iptables -D FORWARD -i $IFACE -d 8.8.8.8 -p tcp --dport 443 -j DROP 2>/dev/null
    sudo iptables -D FORWARD -i $IFACE -d 8.8.4.4 -p tcp --dport 443 -j DROP 2>/dev/null
    sudo iptables -D FORWARD -i $IFACE -d 1.1.1.1 -p tcp --dport 443 -j DROP 2>/dev/null
    sudo iptables -D FORWARD -i $IFACE -d 1.0.0.1 -p tcp --dport 443 -j DROP 2>/dev/null
    sudo iptables -D FORWARD -i $IFACE -j DROP 2>/dev/null

    # Remove NAT passthrough and port 80 interception rules if they exist
    if test -f /tmp/cp_ext_iface.txt
        set EXT_IFACE (cat /tmp/cp_ext_iface.txt)
        sudo iptables -t nat -D POSTROUTING -o $EXT_IFACE -j MASQUERADE 2>/dev/null
        sudo iptables -D FORWARD -i $IFACE -o $EXT_IFACE -j ACCEPT 2>/dev/null
        sudo iptables -D FORWARD -i $EXT_IFACE -o $IFACE -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
        sudo iptables -t nat -D PREROUTING -i $IFACE -p tcp --dport 80 -j DNAT --to-destination $GATEWAY:80 2>/dev/null
        rm -f /tmp/cp_ext_iface.txt
    end

    # 3. Restore interface to NetworkManager
    sudo nmcli device set $IFACE managed yes
    sudo ip addr flush dev $IFACE
    sudo ip link set dev $IFACE down
    sleep 1
    
    # Re-enable IPv6
    sudo sysctl -w net.ipv6.conf.$IFACE.disable_ipv6=0 > /dev/null

    # Let NetworkManager naturally take over and auto-connect to known networks
    echo "[+] NetworkManager restored control. Auto-connecting..."

    # Cleanup temp files
    sudo rm -f /tmp/cp_hostapd.conf /tmp/cp_dnsmasq.conf /tmp/cp_dnsmasq.pid /tmp/cp_hostapd.pid

    echo "[+] Wi-Fi restored."
else
    echo "Usage: ./open_hotspot.fish --start <SSID> | --stop"
end