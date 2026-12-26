import {motion} from "framer-motion"
import { FaBrain, FaChartLine, FaPython } from "react-icons/fa"

const skillsInfo = [
  {
    icon: FaPython,
    title: "Programming",
    description: "Working with programming languages and data tools.",
    tags: ["Python", "SQL", "R"],
  },
  {
    icon: FaBrain,
    title: "Machine Learning",
    description: "Applying machine learning techniques to data problems.",
    tags: ["Scikit-learn", "TensorFlow", "Pandas", "NumPy"],
  },
  {
    icon: FaChartLine,
    title: "Data Analysis",
    description: "Analyzing data and presenting findings clearly.",
    tags: ["Statistics", "Matplotlib", "Seaborn", "Tableau"],
  },
]


const Skills = () => {
  return (
    <motion.div
    initial={{ opacity: 0, y: 50 }}
    whileInView={{ opacity: 1, y: 0 }}
    transition={{ duration: 1, ease: "easeInOut" }}
    viewport={{ once: false, amount: 0.2 }}
    id="skills"
    className="py-20 bg-dark-100"
    >
        <div className='container mx-auto px-6 text-center'>
            <h2 className='text-3xl font-bold text-center mb-4'>
                My <span className='text-purple'>Skills</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80'>
                I have a strong foundation in data science and possess a diverse set of skills that enable me to tackle complex problems and extract valuable insights from data. My expertise spans across various domains, including machine learning, statistical analysis, data visualization, and programming. I am proficient in using tools and technologies such as Python, R, SQL, and popular libraries like Pandas, NumPy, Scikit-learn, and TensorFlow. Additionally, I have experience with data visualization tools like Matplotlib, Seaborn, and Tableau. My ability to analyze large datasets, build predictive models, and communicate findings effectively allows me to contribute meaningfully to data-driven decision-making processes.
            </p>
            <div className='grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-8 mt-8 mx-auto max-w-4xl'>
                {
                    skillsInfo.map((skill, index) => (
                        <motion.div
                        className='bg-dark-300 rounded-2xl p-6 hover:transition-transform hover:duration-300 hover:-translate-y-2 cursor-pointer'
                        key={index}
                        >
                            <div className='flex items-center justify-center text-purple text-4xl mb-4'>
                                <skill.icon className='text-purple w-12 h-12 mr-6'/> 
                            
                            <h3 className='text-xl font-semibold mb-3'>{skill.title}</h3>
                            </div>
                            <p className='text-white/80'>{skill.description}</p>
                            <div className=' flex flex-wrap gap-2'>
                                {skill.tags.map((tech) => (
                                    <span key={tech} className='inline-block bg-purple text-white rounded-full px-3 py-1 text-sm font-semibold mr-2 mb-2'>
                                        {tech}
                                    </span>
                                ))}
                            </div>
                        </motion.div>
                    ))
                }

            </div>
        </div>
    </motion.div>
  )
}

export default Skills