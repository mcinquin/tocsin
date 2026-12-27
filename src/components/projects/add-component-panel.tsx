"use client";

import { PlusIcon, XIcon } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";

/**
 * "Add a component" button revealing the creation form. Client state, so the panel stays open
 * while the page revalidates after each addition (open from the start on an empty project).
 */
export function AddComponentPanel({
  label,
  closeLabel,
  isInitiallyOpen,
  children,
}: {
  label: string;
  closeLabel: string;
  isInitiallyOpen: boolean;
  children: ReactNode;
}) {
  const [isOpen, setIsOpen] = useState(isInitiallyOpen);
  const panelId = useId();
  return (
    <div className="flex flex-col gap-3">
      <Button
        type="button"
        variant={isOpen ? "outline" : "default"}
        className="w-fit"
        aria-expanded={isOpen}
        aria-controls={panelId}
        onClick={() => setIsOpen(!isOpen)}
      >
        {isOpen ? <XIcon aria-hidden="true" /> : <PlusIcon aria-hidden="true" />}
        {isOpen ? closeLabel : label}
      </Button>
      <div id={panelId} hidden={!isOpen}>
        {children}
      </div>
    </div>
  );
}
