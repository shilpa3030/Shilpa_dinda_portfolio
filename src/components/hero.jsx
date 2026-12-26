import React from "react"
import  {motion} from "framer-motion"
import {assets} from '../assets/assets.js'

const Hero = () => {
  return (
    <motion.div
      initial={{ opacity: 0, y: 50 }}
      whileInView={{ opacity: 1, y: 0 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.6, ease: "easeInOut" }}
      viewport={{ once: true }}
      id="home"
      className="flex flex-col justify-center items-center h-screen text-white text-4xl font-bold space-y-4 min-h-screen pt-20 pb-16 bg-gradient-to-b from-dark-100 to-dark-200"
    >
      <div className='container mx-auto px-6 text-center flex flex-col md:flex-row justify-between items-center'>
        {/* Left Section */}
        <div className='md:w-1/2 md:mb-0 mb-6'>
            <h1 className='text-5xl md:text-6xl font-bold mb-4'>
                Hi, I'm <span className='text-purple'>Shilpa Dinda</span>
            </h1>
            <h2 className='text-2xl md:text-3xl font-semibold mb-6 typewriter'>
                I'm a <span className='text-purple'>Data Scientist</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80 mb-8 '>
                I am a passionate data scientist with expertise in machine learning, data analysis, and statistical modeling. I enjoy transforming complex data into actionable insights and solving real-world problems through data-driven solutions.
            </p>
            <div className='flex flex-col md:flex-row justify-center md:justify-start space-y-4 md:space-y-0 md:space-x-4'>
                <a href="projects" className='bg-purple text-white py-2 px-4 rounded-md hover:bg-purple-700 transition-colors duration-300'>
                    View Work
                </a>
                <a href="contact" className='bg-transparent text-white py-2 px-4 rounded-md border border-purple hover:bg-purple hover:text-white transition-colors duration-300'>
                    Contact Me
                </a>
            </div>
        </div>

        {/* Right Section */}
        <div className='md:w-1/2 flex justify-center items-center'>
            <div className='relative w-64 h-64 md:w-80 md:h-80 rounded-full overflow-hidden border-4 border-purple'>
                <div className='absolute inset-0 rounded-full bg-gradient-to-r from-purple to-pink animate-pluse-slow opacity-50'>
                    <motion.img 
                    animate={{ y: [0, -20, 0] }}
                    transition={{ duration: 4, repeat: Infinity, repeatType: "loop" , ease: "easeInOut"}}
                    src={assets.profileImg} alt='Profile' className='relative w-64 h-64 md:w-80 md:h-80 object-cover z-10 animate-float rounded-full' />
                </div>
            </div>
        </div>
      </div>"
               


    </motion.div>
  )
}

export default Hero