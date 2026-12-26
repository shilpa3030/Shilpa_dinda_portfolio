import Hero from "../components/hero"
import About from "../components/about"
import Skills from "../components/skills"
import Projects from "../components/projects"
import Work from "../components/work"
import Contact from "../components/contact"

const Home = () => {
  return (
    <div>
      <Hero/>
      <About/>
      <Skills/>
      <Projects/>
      <Work/>
      <Contact/>
    </div>
  )
}

export default Home