import {
  IconActivityHeartbeat,
  IconAlertTriangle,
  IconAntenna,
  IconBinaryTree,
  IconBug,
  IconCalendarTime,
  IconChartBar,
  IconChecklist,
  IconFileText,
  IconShieldBolt,
  IconDevices,
  IconHelp,
  IconLayoutDashboard,
  IconListDetails,
  IconMail,
  IconMessageChatbot,
  IconNetwork,
  IconPlug,
  IconRadar,
  IconRss,
  IconSettings,
  type Icon,
} from "@tabler/icons-react";

export interface NavItem {
  label: string;
  to: string;
  icon: Icon;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: "Your security",
    items: [
      { label: "Overview", to: "/", icon: IconLayoutDashboard },
      { label: "Security scans", to: "/scans", icon: IconRadar },
      { label: "Vulnerabilities", to: "/vulnerabilities", icon: IconBug },
      { label: "Devices", to: "/devices", icon: IconDevices },
      { label: "System diagnostics", to: "/diagnostics", icon: IconActivityHeartbeat },
    ],
  },
  {
    label: "Monitoring",
    items: [
      { label: "Threat detection", to: "/threats", icon: IconAlertTriangle },
      { label: "Logs and events", to: "/logs", icon: IconListDetails },
      { label: "Behavior", to: "/behavior", icon: IconBinaryTree },
      { label: "Advisories", to: "/advisories", icon: IconRss },
      { label: "Network security", to: "/network", icon: IconNetwork },
      { label: "Field Data", to: "/field", icon: IconAntenna },
      { label: "Email security", to: "/email", icon: IconMail },
    ],
  },
  {
    label: "Reports and tools",
    items: [
      { label: "Always-on protection", to: "/protect", icon: IconShieldBolt },
      { label: "One-page summary", to: "/summary", icon: IconFileText },
      { label: "Baseline check", to: "/baseline", icon: IconChecklist },
      { label: "Analytics and reports", to: "/analytics", icon: IconChartBar },
      { label: "AI security assistant", to: "/assistant", icon: IconMessageChatbot },
      { label: "Scheduled tasks", to: "/schedules", icon: IconCalendarTime },
    ],
  },
  {
    label: "Setup and help",
    items: [
      { label: "Integrations", to: "/integrations", icon: IconPlug },
      { label: "Settings and audit", to: "/settings", icon: IconSettings },
      { label: "Help and glossary", to: "/help", icon: IconHelp },
    ],
  },
];
