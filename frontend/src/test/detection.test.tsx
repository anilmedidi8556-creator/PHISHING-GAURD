import React from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { RiskGauge } from '../components/detection/RiskGauge';
import { ConfusionMatrixCard } from '../components/detection/ConfusionMatrixCard';

describe('RiskGauge Component', () => {
  it('renders safe score correctly', () => {
    render(<RiskGauge score={15} />);
    expect(screen.getByText('15')).toBeInTheDocument();
    expect(screen.getByText('SAFE')).toBeInTheDocument();
  });

  it('renders suspicious score correctly', () => {
    render(<RiskGauge score={55} />);
    expect(screen.getByText('55')).toBeInTheDocument();
    expect(screen.getByText('SUSPICIOUS')).toBeInTheDocument();
  });

  it('renders malicious score correctly', () => {
    render(<RiskGauge score={85} />);
    expect(screen.getByText('85')).toBeInTheDocument();
    expect(screen.getByText('MALICIOUS')).toBeInTheDocument();
  });
});

describe('ConfusionMatrixCard Component', () => {
  it('renders matrix numbers and computed rates properly', () => {
    const matrix = { tn: 90, fp: 10, fn: 5, tp: 95 };
    render(<ConfusionMatrixCard matrix={matrix} title="Test Matrix" />);
    expect(screen.getByText('Test Matrix')).toBeInTheDocument();
    expect(screen.getByText('90')).toBeInTheDocument();
    expect(screen.getByText('10')).toBeInTheDocument();
    expect(screen.getByText('5')).toBeInTheDocument();
    expect(screen.getByText('95')).toBeInTheDocument();
    // Accuracy is (90 + 95) / 200 = 92.5%
    expect(screen.getByText('92.5%')).toBeInTheDocument();
  });
});

