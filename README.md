# Shilpa Dinda Portfolio

A single-page portfolio built with React and Vite. It presents Shilpa's profile, skills, projects, experience, and contact information, with Tailwind CSS styling and Framer Motion animations.

## Requirements

- Node.js 20.19+ or 22.12+
- npm

## Setup

From the project root, install the locked dependencies and start the development server:

```bash
npm ci
npm run dev
```

Vite prints the local URL when the server is ready (normally `http://localhost:5173`).

## Commands

| Command | Description |
| --- | --- |
| `npm run dev` | Start the Vite development server |
| `npm run build` | Create the production build in `dist/` |
| `npm run preview` | Serve the production build locally |
| `npm run lint` | Run Oxlint |

## Project layout

- `src/components/` contains the portfolio sections and shared UI.
- `src/pages/home.jsx` assembles the home page.
- `src/assets/` contains shared assets, including the profile image.
- `public/` contains files served directly by Vite.

## Runtime fixes

- The About section now imports the shared assets and has its missing information data.
- The Skills section now defines the data it renders.
- The Work section handles the absence of experience entries with a placeholder instead of throwing an error.
- The Projects section imports its card component and shows a placeholder until project entries are configured.
- Contact icons and mobile navigation icons now use valid React icon imports.

## Validation

Run `npm run build` to confirm the app compiles for production. Run `npm run lint` for lint feedback; the repository also contains bundled example projects under `src/assets/`, so lint may report warnings in those files.
