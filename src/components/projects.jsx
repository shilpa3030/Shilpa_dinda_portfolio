import {motion} from "framer-motion"
import { FaArrowRight } from "react-icons/fa6"
import Projectcard from "./projectcard"

const projectsInfo = []

const Projects = () => {
  return (
    <motion.div 
    initial={{ opacity: 0, y: 50 }}
    whileInView={{ opacity: 1, y: 0 }}
    transition={{ duration: 1, ease: "easeInOut" }}
    viewport={{ once: false, amount: 0.2 }}
    id="projects"
    className="py-20 bg-dark-200"
    >
        <div className='container mx-auto px-6 text-center'>
            <h2 className='text-3xl font-bold text-center mb-4'>
                My <span className='text-purple'>Projects</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80 text-center mb-16 mx-auto max-w-4xl'>
                Here are some of the projects I have worked on. Each project represents a unique challenge and an opportunity to apply my skills and knowledge.
            </p>
            <div className='grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-8 mt-8 mx-auto max-w-4xl'>
                {/* projects */}
                {projectsInfo.length === 0 ? (
                    <p className='col-span-full text-white/80'>Project details will be added soon.</p>
                ) : (
                    projectsInfo.map((project, index) => (
                        <Projectcard key={index} {...project} />
                    ))
                )}

            </div>
            <div className='mt-12 text-center'>
                <a href='#' className='inline-flex items-center gap-2 bg-purple text-white py-2 px-4 rounded-md hover:bg-purple-700 transition-colors duration-300'>
                    <span>View All Projects</span>
                    <FaArrowRight className="ml-2"/>
                </a>

            </div>
        </div>
    </motion.div>
  )
}

export default Projects