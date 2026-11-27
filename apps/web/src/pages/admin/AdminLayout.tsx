import { NavLink, Outlet } from 'react-router';
import { Icon, type IconName } from '../../components/Icon.tsx';

const TABS: { to: string; label: string; icon: IconName }[] = [
  { to: 'anomalies', label: 'Review queue', icon: 'flag' },
  { to: 'devices', label: 'Devices', icon: 'scanner' },
  { to: 'items', label: 'Items', icon: 'box' },
];

export function AdminLayout() {
  return (
    <div className="page admin">
      <header className="page-head">
        <p className="eyebrow">Admin console</p>
        <h1 className="page-head__title">Custody operations</h1>
      </header>
      <nav className="tabs" aria-label="Admin sections">
        {TABS.map((tab) => (
          <NavLink
            key={tab.to}
            to={tab.to}
            className={({ isActive }) => `tabs__tab${isActive ? ' is-active' : ''}`}
          >
            <Icon name={tab.icon} size={16} />
            {tab.label}
          </NavLink>
        ))}
      </nav>
      <Outlet />
    </div>
  );
}
