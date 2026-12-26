import {motion} from "framer-motion"
import { FaChartLine, FaBrain } from "react-icons/fa"
import {assets} from "../assets/assets.js"

const aboutInfo = [
  {
    icon: FaBrain,
    title: "Machine Learning",
    description: "Building predictive models to turn data into useful insights.",
  },
  {
    icon: FaChartLine,
    title: "Data Analysis",
    description: "Exploring and communicating patterns through data.",
  },
]


const About = () => {
  return (
    <motion.div
    initial={{ opacity: 0, y: 50 }}
    whileInView={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.6, ease: "easeInOut" }}
    viewport={{ once: true }}
    id="about"
    className='py-20 bg-dark-200'
    >
        <div className='container mx-auto px-6 text-center'>
            {/*heading*/}
            <h2 className='text-3xl font-bold text-center mb-4'>
                About
                <span className='text-purple'>Me</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80 mb-8'>
                I am a passionate data scientist with expertise in machine learning, data analysis, and statistical modeling. I enjoy transforming complex data into actionable insights and solving real-world problems through data-driven solutions.
            </p>
            {/*image and my journey*/}
            <div className='flex flex-col md:flex-row justify-center  gap-12 items-center space-y-6 md:space-y-0 md:space-x-6'>
                <div className='md:w-1/2 flex overflow-hidden rounded-2xl'>
                    <motion.img
                    initial={{ opacity: 0, y: 50 }}
                    whileInView={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.9, ease: "easeInOut" }}
                    viewport={{ once: false, amount: 0.2 }} 
                    className='w-full h-full object-cover'
                    src={assets.profileImg} alt="Profile" />

                </div>
                {/*content*/}
                <motion.div 
                initial={{ opacity: 0, y: 50 }}
                whileInView={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.9, ease: "easeInOut" }}
                viewport={{ once: false, amount: 0.2 }}
                className='md:w-1/2 '
                >
                    <div className='rounded-2xl p-8'>
                        <h3 className='text-2xl font-semibold mb-6'>My Journey</h3>
                        <p className='text-lg md:text-xl text-white/80 mb-4'>
                            I have always been fascinated by the power of data to reveal hidden patterns and drive informed decision-making. My journey in data science began with a curiosity about how numbers could tell stories and lead to meaningful insights.
                        </p>
                        <p className='text-lg md:text-xl text-white/80'>
                            Over the years, I have honed my skills in various data science techniques, including machine learning algorithms, statistical analysis, and data visualization. I have worked on diverse projects that have allowed me to apply these skills to real-world problems, from predictive modeling to data-driven strategy development.
                        </p>
                        {/*cards*/}
                        <div className='grid grid-cols-1 md:grid-cols-2 gap-6 mt-8'>
                            {
                                aboutInfo.map((data, index) => (
                                    <motion.div
                                    className='bg-dark-300 rounded-2xl p-6 transition-transform duration-300 hover:-translate-y-2 cursor-pointer'
                                    key={index}
                                    >
                                        <div className='text-purple text-4xl mb-4'>
                                            <data.icon/> 
                                        </div>
                                        <h3 className='text-xl font-semibold mb-3'>{data.title}</h3>
                                        <p className='text-white/80'>{data.description}</p>
                                    </motion.div>
                                ))
                            }

                        </div>


                    </div>
                    

                </motion.div>

            </div>


        </div>
    </motion.div>
  )
}

export default About