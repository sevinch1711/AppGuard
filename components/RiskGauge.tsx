import React from 'react';
import { RadialBarChart, RadialBar, PolarAngleAxis, ResponsiveContainer } from 'recharts';
import { RiskLevel } from '../types';

interface RiskGaugeProps {
  score: number;
  level: RiskLevel;
  label: string;
}

const RiskGauge: React.FC<RiskGaugeProps> = ({ score, level, label }) => {
  const data = [{ name: 'Risk', value: score }];
  
  let color = '#10b981'; // Green
  if (level === RiskLevel.MODERATE) color = '#f59e0b'; // Yellow
  if (level === RiskLevel.HIGH) color = '#f97316'; // Orange
  if (level === RiskLevel.CRITICAL) color = '#ef4444'; // Red

  return (
    <div className="relative w-full h-64 flex flex-col items-center justify-center">
      <ResponsiveContainer width="100%" height="100%">
        <RadialBarChart 
          cx="50%" 
          cy="50%" 
          innerRadius="60%" 
          outerRadius="90%" 
          barSize={20} 
          data={data} 
          startAngle={180} 
          endAngle={0}
        >
          <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
          <RadialBar
            background
            dataKey="value"
            cornerRadius={10}
            fill={color}
          />
        </RadialBarChart>
      </ResponsiveContainer>
      <div className="absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2 mt-4 text-center">
        <span className="text-4xl font-bold" style={{ color }}>{score}</span>
        <div className="text-gray-400 text-sm">{label}</div>
      </div>
    </div>
  );
};

export default RiskGauge;