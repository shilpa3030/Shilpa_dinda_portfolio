import {motion} from 'framer-motion';

const workExperience = []

const Work = () => {
  return (
    <motion.div
    initial={{ opacity: 0, y: 50 }}
    whileInView={{ opacity: 1, y: 0 }}
    transition={{ duration: 1, ease: "easeInOut" }}
    viewport={{ once: false, amount: 0.2 }}
    id="experience"   
    className="py-20 bg-dark-200"
    >
        <div className='container mx-auto px-6 text-center'>
            <h2 className='text-3xl font-bold text-center mb-4'>
                Work <span className='text-purple'>Experience</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80 text-center mb-16 mx-auto max-w-4xl'>
                Here's a brief overview of my work experience and the projects I've been involved in.
            </p>
            <div className='max-w-4xl mx-auto'>
                <div className='space-y-12'>
                    {workExperience.length === 0 ? (
                        <p className='text-lg text-white/80'>Work experience details will be added soon.</p>
                    ) : (
                        workExperience.map((experience, index) => (
                            <div key={index} className=' relative pl-12 before:content-[""] before:absolute before:left-0 before:top-0 before:w-[2px] before:h-full before:bg-purple cursor-pointer hover:translate-y-2 transition-all duration-300'>
                                {/* Dot */ }
                                <div className='absolute left-[-0.5rem] top-0 w-6 h-6 bg-purple rounded-full'>

                                </div>
                                {/* box */ }
                                <div className='bg-dark-300 p-6 rounded-2xl'>
                                    <div className='flex justify-between items-start mb-2'>
                                        <h3 className='text-xl font-semibold mb-2'>{experience.role}</h3>
                                        <span className='text-purple font-bold px-4 py-2 bg-purple/20 rounded-full md:text-sm'>
                                            {experience.duration}
                                        </span>
                                    </div>
                                    <p className='text-lg text-white/80 mb-4'>{experience.company}</p>
                                    <p className='text-md text-white/60 mb-4'>{experience.description}</p>

                                </div>
                            </div>
                        ))
                    )}

                </div>

            </div>
        </div>
        
    </motion.div>
  )
}

export default Work