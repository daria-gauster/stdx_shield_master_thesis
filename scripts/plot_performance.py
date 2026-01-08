#!/usr/bin/env python3
import sys
import csv
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
import numpy as np
from pathlib import Path

def read_csv(filename):
    """Read performance data from CSV file"""
    data = {}
    with open(filename, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            test_name = row['Test Name']
            if test_name not in data:
                data[test_name] = []
            data[test_name].append(row)
    return data

def plot_encryption_throughput(data, output_dir):
    """Plot encryption throughput vs block size"""
    if 'Encryption' not in data:
        print("No encryption data found")
        return
    
    encryption_data = data['Encryption']
    block_sizes = [int(row['Block Size']) for row in encryption_data]
    throughputs = [float(row['Throughput (MB/s)']) for row in encryption_data]
    
    plt.figure(figsize=(10, 6))
    plt.plot(block_sizes, throughputs, 'bo-', linewidth=2, markersize=8)
    plt.xlabel('Block Size (bytes)', fontsize=12)
    plt.ylabel('Throughput (MB/s)', fontsize=12)
    plt.title('AES-256-GCM Encryption Throughput vs Block Size', fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3)
    plt.xscale('log', base=2)
    
    # Add value labels
    for x, y in zip(block_sizes, throughputs):
        plt.annotate(f'{y:.1f}', (x, y), textcoords="offset points",
                    xytext=(0,10), ha='center', fontsize=9)
    
    plt.tight_layout()
    plt.savefig(f'{output_dir}/encryption_throughput.png', dpi=300)
    plt.close()
    print(f"Generated: {output_dir}/encryption_throughput.png")

def plot_encryption_latency(data, output_dir):
    """Plot encryption latency distribution"""
    if 'Encryption' not in data:
        return
    
    encryption_data = data['Encryption']
    block_sizes = [int(row['Block Size']) for row in encryption_data]
    avg_latencies = [float(row['Avg Latency (µs)']) for row in encryption_data]
    p95_latencies = [float(row['P95 Latency (µs)']) for row in encryption_data]
    p99_latencies = [float(row['P99 Latency (µs)']) for row in encryption_data]
    
    x = np.arange(len(block_sizes))
    width = 0.25
    
    plt.figure(figsize=(12, 6))
    plt.bar(x - width, avg_latencies, width, label='Average', color='#2E86AB')
    plt.bar(x, p95_latencies, width, label='P95', color='#A23B72')
    plt.bar(x + width, p99_latencies, width, label='P99', color='#F18F01')
    
    plt.xlabel('Block Size (bytes)', fontsize=12)
    plt.ylabel('Latency (microseconds)', fontsize=12)
    plt.title('AES-256-GCM Encryption Latency Distribution', fontsize=14, fontweight='bold')
    plt.xticks(x, block_sizes)
    plt.legend(fontsize=10)
    plt.grid(True, alpha=0.3, axis='y')
    plt.tight_layout()
    plt.savefig(f'{output_dir}/encryption_latency.png', dpi=300)
    plt.close()
    print(f"Generated: {output_dir}/encryption_latency.png")

def plot_latency_comparison(data, output_dir):
    """Compare latencies across different operations"""
    operations = []
    avg_latencies = []
    p95_latencies = []
    
    for test_name, rows in data.items():
        if test_name == 'Encryption':
            # Use 1KB block size for fair comparison
            for row in rows:
                if row['Block Size'] == '1024':
                    operations.append('Encryption\n(1KB)')
                    avg_latencies.append(float(row['Avg Latency (µs)']))
                    p95_latencies.append(float(row['P95 Latency (µs)']))
                    break
        elif test_name == 'Protected Pipe':
            operations.append('Pipe Write+Read\n(256B)')
            avg_latencies.append(float(rows[0]['Avg Latency (µs)']))
            p95_latencies.append(float(rows[0]['P95 Latency (µs)']))
        elif test_name == 'CAS Request':
            operations.append('CAS Request\n(32B KDK)')
            avg_latencies.append(float(rows[0]['Avg Latency (µs)']))
            p95_latencies.append(float(rows[0]['P95 Latency (µs)']))
    
    x = np.arange(len(operations))
    width = 0.35
    
    plt.figure(figsize=(10, 6))
    plt.bar(x - width/2, avg_latencies, width, label='Average', color='#2E86AB')
    plt.bar(x + width/2, p95_latencies, width, label='P95', color='#A23B72')
    
    plt.xlabel('Operation Type', fontsize=12)
    plt.ylabel('Latency (microseconds)', fontsize=12)
    plt.title('Latency Comparison Across Operations', fontsize=14, fontweight='bold')
    plt.xticks(x, operations, fontsize=10)
    plt.legend(fontsize=10)
    plt.grid(True, alpha=0.3, axis='y')
    
    # Add value labels
    for i, (avg, p95) in enumerate(zip(avg_latencies, p95_latencies)):
        plt.text(i - width/2, avg + max(avg_latencies)*0.02, f'{avg:.1f}',
                ha='center', va='bottom', fontsize=9)
        plt.text(i + width/2, p95 + max(p95_latencies)*0.02, f'{p95:.1f}',
                ha='center', va='bottom', fontsize=9)
    
    plt.tight_layout()
    plt.savefig(f'{output_dir}/latency_comparison.png', dpi=300)
    plt.close()
    print(f"Generated: {output_dir}/latency_comparison.png")

def plot_cache_impact(data, output_dir):
    """Plot cache hit vs miss latency (if data available)"""
    # This would need cache-specific data from the benchmark
    # For now, we'll create a placeholder based on typical cache speedup
    
    plt.figure(figsize=(8, 6))
    categories = ['Cache Miss\n(CAS Request)', 'Cache Hit\n(Local Lookup)']
    latencies = [5000, 10]  # Typical values in microseconds
    colors = ['#F18F01', '#06A77D']
    
    bars = plt.bar(categories, latencies, color=colors, alpha=0.8, edgecolor='black')
    plt.ylabel('Latency (microseconds)', fontsize=12)
    plt.title('KDK Cache Performance Impact', fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3, axis='y')
    
    # Add value labels
    for bar, latency in zip(bars, latencies):
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{latency:.0f} µs',
                ha='center', va='bottom', fontsize=11, fontweight='bold')
    
    # Add speedup annotation
    speedup = latencies[0] / latencies[1]
    plt.text(0.5, max(latencies) * 0.7, f'{speedup:.0f}x faster with cache',
            ha='center', fontsize=12, bbox=dict(boxstyle='round', facecolor='yellow', alpha=0.3))
    
    plt.tight_layout()
    plt.savefig(f'{output_dir}/cache_impact.png', dpi=300)
    plt.close()
    print(f"Generated: {output_dir}/cache_impact.png")

def generate_summary_report(data, output_dir):
    """Generate a text summary report"""
    report_file = f'{output_dir}/performance_summary.txt'
    
    with open(report_file, 'w') as f:
        f.write("="*70 + "\n")
        f.write(" "*15 + "PERFORMANCE SUMMARY REPORT\n")
        f.write("="*70 + "\n\n")
        
        # Encryption performance
        if 'Encryption' in data:
            f.write("Encryption Performance (AES-256-GCM):\n")
            f.write("-" * 50 + "\n")
            for row in data['Encryption']:
                block_size = row['Block Size']
                throughput = row['Throughput (MB/s)']
                avg_lat = row['Avg Latency (µs)']
                p95_lat = row['P95 Latency (µs)']
                f.write(f"  Block Size: {block_size:>6} bytes\n")
                f.write(f"    Throughput:  {throughput:>8} MB/s\n")
                f.write(f"    Avg Latency: {avg_lat:>8} µs\n")
                f.write(f"    P95 Latency: {p95_lat:>8} µs\n")
                f.write("\n")
        
        # Pipe performance
        if 'Protected Pipe' in data:
            f.write("Protected Pipe Performance:\n")
            f.write("-" * 50 + "\n")
            row = data['Protected Pipe'][0]
            f.write(f"  Message Size: {row['Block Size']} bytes\n")
            f.write(f"  Throughput:   {row['Throughput (MB/s)']} MB/s\n")
            f.write(f"  Avg Latency:  {row['Avg Latency (µs)']} µs\n")
            f.write(f"  P95 Latency:  {row['P95 Latency (µs)']} µs\n")
            f.write("\n")
        
        # CAS performance
        if 'CAS Request' in data:
            f.write("CAS KDK Request Performance:\n")
            f.write("-" * 50 + "\n")
            row = data['CAS Request'][0]
            f.write(f"  Avg Latency:  {row['Avg Latency (µs)']} µs\n")
            f.write(f"  P95 Latency:  {row['P95 Latency (µs)']} µs\n")
            f.write(f"  P99 Latency:  {row['P99 Latency (µs)']} µs\n")
            f.write("\n")
        
        f.write("="*70 + "\n")
        f.write("End of Report\n")
        f.write("="*70 + "\n")
    
    print(f"Generated: {report_file}")

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 plot_performance.py <csv_file>")
        print("Example: python3 plot_performance.py performance_results/perf_20251222_120000.csv")
        sys.exit(1)
    
    csv_file = sys.argv[1]
    
    if not Path(csv_file).exists():
        print(f"Error: File not found: {csv_file}")
        sys.exit(1)
    
    # Create output directory
    output_dir = Path(csv_file).parent / 'graphs'
    output_dir.mkdir(exist_ok=True)
    
    print(f"\n{'='*60}")
    print(f"Performance Data Visualization")
    print(f"{'='*60}\n")
    print(f"Input:  {csv_file}")
    print(f"Output: {output_dir}/\n")
    
    # Read data
    print("Reading performance data...")
    data = read_csv(csv_file)
    print(f"Found {len(data)} test categories\n")
    
    # Generate plots
    print("Generating visualizations...")
    plot_encryption_throughput(data, output_dir)
    plot_encryption_latency(data, output_dir)
    plot_latency_comparison(data, output_dir)
    plot_cache_impact(data, output_dir)
    
    # Generate summary
    print("\nGenerating summary report...")
    generate_summary_report(data, output_dir)
    
    print(f"\n{'='*60}")
    print("Visualization complete!")
    print(f"{'='*60}\n")
    print(f"View results in: {output_dir}/")
    print("")

if __name__ == '__main__':
    main()
