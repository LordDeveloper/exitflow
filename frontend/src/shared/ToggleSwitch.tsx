import type { ComponentPropsWithoutRef, ReactNode } from 'react';

type Props = Omit<ComponentPropsWithoutRef<'input'>, 'type' | 'role' | 'children' | 'className'> & {
  children: ReactNode;
  className?: string;
};

export function ToggleSwitch({ children, className = '', ...input }: Props) {
  return <label className={`switch switch-compact ${className}`}>
    <input {...input} type="checkbox" role="switch" />
    <span className="switch-ui" aria-hidden="true" />
    <span>{children}</span>
  </label>;
}
