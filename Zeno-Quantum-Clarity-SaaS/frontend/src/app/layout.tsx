import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Zeno Quantum Clarity — Enterprise SaaS',
  description: 'Multi-tenant Cryptographic Asset Discovery & Post-Quantum Readiness SaaS',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
