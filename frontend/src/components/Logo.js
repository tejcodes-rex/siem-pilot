import React from 'react';
import './Logo.css';

const Logo = ({ size = 'medium', showText = true }) => {
  const sizes = {
    small: { icon: 24, text: 16 },
    medium: { icon: 32, text: 20 },
    large: { icon: 48, text: 28 }
  };

  const currentSize = sizes[size];

  return (
    <div className={`logo-container logo-${size}`}>
      <svg
        width={currentSize.icon}
        height={currentSize.icon}
        viewBox="0 0 48 48"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="logo-icon"
      >
        {/* Plane/Pilot Icon - Modern geometric design */}
        <defs>
          <linearGradient id="logoGradient" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#3b82f6" />
            <stop offset="100%" stopColor="#1e40af" />
          </linearGradient>
        </defs>

        {/* Main plane body */}
        <path
          d="M24 8 L40 20 L40 24 L28 20 L28 32 L32 36 L32 38 L24 36 L16 38 L16 36 L20 32 L20 20 L8 24 L8 20 L24 8Z"
          fill="url(#logoGradient)"
          strokeWidth="1.5"
          stroke="#60a5fa"
          strokeLinejoin="round"
        />

        {/* Cockpit window */}
        <circle cx="24" cy="16" r="3" fill="#1e293b" opacity="0.6"/>

        {/* Wing accent lines */}
        <line x1="20" y1="20" x2="28" y2="20" stroke="#60a5fa" strokeWidth="1" opacity="0.8"/>
        <line x1="20" y1="24" x2="28" y2="24" stroke="#60a5fa" strokeWidth="1" opacity="0.8"/>
      </svg>

      {showText && (
        <span className="logo-text" style={{ fontSize: currentSize.text }}>
          SIEM-Pilot
        </span>
      )}
    </div>
  );
};

export default Logo;
