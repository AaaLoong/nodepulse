import { Toaster as Sonner } from "sonner";
import { useTheme } from "@/hooks/useTheme";

export function Toaster() {
  const { theme } = useTheme();
  return (
    <Sonner
      theme={theme}
      position="top-right"
      richColors={false}
      toastOptions={{
        classNames: {
          toast:
            "bg-card text-card-foreground border border-border shadow-lg text-[13px] rounded-lg",
          title: "font-medium",
          description: "text-muted-foreground text-xs",
        },
      }}
    />
  );
}
