import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.jsx';
import './styles.css';
// After every other stylesheet, so the shared standard of the DISCOVER / DIAGNOSE / DESIGN / DRIVE pages wins.
import './ux-standard.css';

createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
