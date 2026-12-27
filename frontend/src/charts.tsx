import { useEffect, useRef } from "react";
import { blue, mint, amber, red } from "./palette";
import * as echarts from "echarts/core";
import {
  BarChart,
  GaugeChart,
  GraphChart,
  HeatmapChart,
  LineChart,
  RadarChart,
  PieChart,
} from "echarts/charts";
import {
  GridComponent,
  TooltipComponent,
  RadarComponent,
  LegendComponent,
  VisualMapComponent,
} from "echarts/components";
import { SVGRenderer } from "echarts/renderers";

echarts.use([
  BarChart,
  GaugeChart,
  GraphChart,
  HeatmapChart,
  LineChart,
  RadarChart,
  PieChart,
  GridComponent,
  TooltipComponent,
  RadarComponent,
  LegendComponent,
  VisualMapComponent,
  SVGRenderer,
]);

export default function Chart({
  options,
  className,
  onPick,
}: {
  options: object;
  className?: string;
  onPick?: (params: { name?: string; seriesName?: string; data?: unknown }) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const instance = useRef<echarts.ECharts | null>(null);
  useEffect(() => {
    const chart = echarts.init(ref.current!, undefined, { renderer: "svg" });
    instance.current = chart;
    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(ref.current!);
    return () => {
      ro.disconnect();
      chart.dispose();
      instance.current = null;
    };
  }, []);
  useEffect(() => {
    instance.current?.setOption(
      {
        color: [blue, mint, amber, red],
        animation: false,
        textStyle: { fontFamily: "system-ui" },
        ...options,
        tooltip: { renderMode: "richText", confine: true, ...(options as { tooltip?: object }).tooltip },
      },
      { notMerge: true, lazyUpdate: true },
    );
  }, [options]);
  useEffect(() => {
    const chart = instance.current;
    if (chart && onPick) chart.on("click", onPick);
    return () => {
      if (chart && onPick) chart.off("click", onPick);
    };
  }, [onPick]);
  return <div className={"graph" + (className ? " " + className : "")} ref={ref} />;
}
