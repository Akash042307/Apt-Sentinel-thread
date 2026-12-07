import { useEffect, useRef } from 'react';
import Chart from 'chart.js/auto';

interface ChartWidgetProps {
  type: 'line' | 'bar' | 'doughnut';
  labels: string[];
  datasets: Array<{
    label: string;
    data: number[];
    backgroundColor?: string | string[];
    borderColor?: string | string[];
    borderWidth?: number;
    tension?: number;
    fill?: boolean;
  }>;
  emptyText?: string;
}

export function ChartJsWidget({ type, labels, datasets, emptyText = 'No telemetry data captured yet.' }: ChartWidgetProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  const hasData = labels.length > 0 && datasets.some((d) => d.data.some((v) => v > 0));

  useEffect(() => {
    if (!canvasRef.current || !hasData) {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
      return;
    }

    if (chartRef.current) {
      chartRef.current.destroy();
    }

    chartRef.current = new Chart(canvasRef.current, {
      type,
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            labels: {
              color: '#8EB89C',
              font: { size: 11, family: 'monospace' },
            },
          },
        },
        scales:
          type === 'doughnut'
            ? undefined
            : {
                x: {
                  ticks: { color: '#8EB89C', font: { size: 10 } },
                  grid: { color: 'rgba(4, 191, 85, 0.12)' },
                },
                y: {
                  beginAtZero: true,
                  ticks: { color: '#8EB89C', font: { size: 10 } },
                  grid: { color: 'rgba(4, 191, 85, 0.12)' },
                },
              },
      },
    });

    return () => {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
    };
  }, [type, hasData, JSON.stringify(labels), JSON.stringify(datasets)]);

  if (!hasData) {
    return (
      <div className="h-full flex items-center justify-center text-xs text-[#8EB89C]/70 font-mono">
        {emptyText}
      </div>
    );
  }

  return <canvas ref={canvasRef} />;
}
