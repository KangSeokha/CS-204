#!/bin/bash

# This script automates the process of setting up a Long Fat Pipe (LFP) network
# environment, generating TCP traffic, and capturing it for analysis.

# Network interface to apply settings to
INTERFACE="eth0" # Change this to your network interface

# LFP Network Conditions
DELAY="75ms"
LOSS="0.1%"
RATE="100mbit"
DURATION=60 # seconds

# TCP Congestion Control Algorithms to test
ALGORITHMS=("reno" "cubic" "bbr")

# --- Functions ---

setup_lfp() {
    echo "Setting up LFP conditions on $INTERFACE..."
    
    # Check current limits
    echo "Current TCP buffer limits:"
    sysctl net.core.rmem_max
    sysctl net.core.wmem_max
    sysctl net.ipv4.tcp_rmem
    sysctl net.ipv4.tcp_wmem

    # Increase TCP buffer limits to allow larger window sizes
    # Note: net.core.rmem_max/wmem_max might fail in Docker (Operation not permitted), 
    # but net.ipv4.tcp_rmem/tcp_wmem usually work and control autotuning.
    echo "Attempting to increase TCP buffer limits..."
    sysctl -w net.core.rmem_max=2500000 2>/dev/null || echo "Note: Could not set rmem_max (expected in Docker)"
    sysctl -w net.core.wmem_max=2500000 2>/dev/null || echo "Note: Could not set wmem_max (expected in Docker)"
    sysctl -w net.ipv4.tcp_rmem="4096 87380 12582912" || echo "Failed to set tcp_rmem"
    sysctl -w net.ipv4.tcp_wmem="4096 16384 12582912" || echo "Failed to set tcp_wmem"

    # Clear existing rules
    tc qdisc del dev $INTERFACE root
    # Add new rules
    # We add 'limit 5000' to create a large buffer (Bufferbloat scenario)
    tc qdisc add dev $INTERFACE root netem delay $DELAY loss $LOSS rate $RATE limit 5000
    echo "LFP conditions set."
}

run_test() {
    local algo=$1
    echo "--- Running test for $algo ---"

    # 1. Set TCP Congestion Control Algorithm
    echo "Setting TCP congestion control to $algo..."
    sysctl -w net.ipv4.tcp_congestion_control=$algo

    # 2. Start tcpdump to capture traffic
    echo "Starting tcpdump..."
    CAPTURE_FILE="captures/${algo}_capture.pcap"
    # We add 'port 5201' to filter for only iperf3 traffic
    tcpdump -i $INTERFACE -w $CAPTURE_FILE 'port 5201' &
    TCPDUMP_PID=$!

    # Give tcpdump a moment to start
    sleep 2

    # 3. Start iperf to generate traffic
    # Make sure you have an iperf server running on another machine.
    # We use host.docker.internal, a special DNS name that resolves to the host machine from within the container.
    echo "Starting iperf client..."
    # We REMOVED the -w flag.
    # Why? In Docker, we cannot easily raise the max fixed buffer size (rmem_max/wmem_max).
    # However, we CAN raise the autotuning limits (tcp_rmem/tcp_wmem).
    # By removing -w, iperf3 uses autotuning, which can now reach larger window sizes (up to ~4MB or 6MB as set above).
    iperf3 -c host.docker.internal -p 5201 -t $DURATION

    # 4. Stop tcpdump
    echo "Stopping tcpdump..."
    kill $TCPDUMP_PID
    sleep 2
    echo "Test for $algo finished. Capture saved to $CAPTURE_FILE"
    
    # Add a pause to allow the iperf3 server to reset for the next test
    echo "Pausing for 5 seconds before the next test..."
    sleep 5
}

cleanup() {
    echo "Cleaning up network settings..."
    tc qdisc del dev $INTERFACE root
    echo "Cleanup complete."
}

# --- Main Script ---

# Load TCP modules that might not be loaded by default
echo "Attempting to load TCP BBR module..."
modprobe tcp_bbr || echo "Warning: Could not load tcp_bbr module. The BBR test may fail."

# Check and print available TCP congestion control algorithms
echo "----------------------------------------"
echo "Available TCP congestion control algorithms:"
sysctl net.ipv4.tcp_available_congestion_control
echo "----------------------------------------"

# Create captures directory if it doesn't exist
mkdir -p captures

# Trap SIGINT to ensure cleanup happens
trap cleanup EXIT

# Setup LFP
setup_lfp

# Run tests for each algorithm
for algo in "${ALGORITHMS[@]}"; do
    run_test $algo
done

echo "All tests completed."

