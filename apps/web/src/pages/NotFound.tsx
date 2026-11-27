import { Link } from 'react-router';
import { EmptyState } from '../components/States.tsx';

export function NotFoundPage() {
  return (
    <div className="page page--narrow">
      <EmptyState
        icon="search"
        title="Page not found"
        action={
          <Link className="button" to="/">
            Verify an item
          </Link>
        }
      >
        There’s nothing at this address.
      </EmptyState>
    </div>
  );
}
