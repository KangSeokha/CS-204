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
    # Clear existing rules
    tc qdisc del dev $INTERFACE root
    # Add new rules
    tc qdisc add dev $INTERFACE root netem delay $DELAY loss $LOSS rate $RATE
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
    # We add the -w flag to set a small TCP window/buffer size.
    # This is crucial for LFP tests to prevent the client from exiting prematurely.
    iperf3 -c host.docker.internal -p 5201 -t $DURATION -w 100K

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

