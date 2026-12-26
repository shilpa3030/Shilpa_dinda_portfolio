import {motion} from 'framer-motion';
import { FaEnvelope, FaMapMarkerAlt, FaPhone } from 'react-icons/fa';
import { FaGithub, FaLinkedin } from 'react-icons/fa6';

const Contact = () => {
  return (
    <motion.div
    initial={{ opacity: 0, y: 50 }}
    whileInView={{ opacity: 1, y: 0 }}
    transition={{ duration: 1, ease: "easeInOut" }}
    viewport={{ once: false, amount: 0.2 }}
    id="contact"
    className="py-20 bg-dark-200"
    >
        <div className='container mx-auto px-6 text-center'>
            <h2 className='text-3xl font-bold text-center mb-4'>
                Get In <span className='text-purple'>Touch</span>
            </h2>
            <p className='text-lg md:text-xl text-white/80 text-center mb-16 mx-auto max-w-4xl'>
                Feel free to reach out to me if you have any questions or opportunities.
            </p>
            <div className='grid grid-cols-1 md:grid-cols-2 gap-12 mt-8 mx-auto max-w-5xl'>
                {/* Contact Info */ }
                <div>
                    <form className='space-y-6'>
                        <div>
                            <label htmlFor="name" className='block text-lg font-medium text-white mb-2'>Name</label>
                            <input type="text" id="name" name="name" className='w-full p-3 rounded-md bg-dark-300 text-white border border-gray-700 focus:outline-none focus:ring-2 focus:ring-purple' required />
                        </div>
                        <div>
                            <label htmlFor="email" className='block text-lg font-medium text-white mb-2'>Email</label>
                            <input type="email" id="email" name="email" className='w-full p-3 rounded-md bg-dark-300 text-white border border-gray-700 focus:outline-none focus:ring-2 focus:ring-purple' required />
                        </div>
                        <div>
                            <label htmlFor="message" className='block text-lg font-medium text-white mb-2'>Message</label>
                            <textarea id="message" name="message" rows="5" className='w-full h-40p-3 rounded-md bg-dark-300 text-white border border-gray-700 focus:outline-none focus:ring-2 focus:ring-purple' required></textarea>
                        </div>
                        <button type="submit" className='bg-purple text-white py-3 px-6 rounded-md hover:bg-purple-700 transition-colors duration-300'>
                            Send Message
                        </button>
                    </form>
                </div>

                {/* Contact Details */ }
                <div className='space-y-8'>
                    <div className='flex items-start '>
                        <div className='text-purple text-2xl mr-4 mt-1'>
                            <FaMapMarkerAlt/>
                        </div>
                        <div>
                            <h3 className='text-xl font-semibold mb-2 text-white'>Location</h3>
                            <p className='text-white/80'>Madhya Pradesh, om vihar colony indore</p>
                        </div>

                    </div>

                    <div className='flex items-start '>
                        <div className='text-purple text-2xl mr-4 mt-1'>
                            <FaEnvelope/>
                        </div>
                        <div>
                            <h3 className='text-xl font-semibold mb-2 text-white'>Email</h3>
                            <p className='text-white/80'>shilpadinda422@gmail.com</p>
                        </div>

                    </div>

                    <div className='flex items-start '>
                        <div className='text-purple text-2xl mr-4 mt-1'>
                            <FaPhone/>
                        </div>
                        <div>
                            <h3 className='text-xl font-semibold mb-2 text-white'>Phone</h3>
                            <p className='text-white/80'>+91 93990 74422</p>
                        </div>
                    </div>
                    <div className='pt-4'>
                        <h3 className='flex space-x-4'>Follow Me</h3>
                        <div className='flex space-x-4'>
                            <a href='#' className='w-12 h-12 rounded-full bg-dark-300 flex items-center justify-center text-purple hover:bg-purple hover:text-white transition duration-300'>
                                <FaGithub/>
                            </a>

                            <a href='#' className='w-12 h-12 rounded-full bg-dark-300 flex items-center justify-center text-blue-400 hover:bg-blue-400 hover:text-white transition duration-300'>
                                <FaLinkedin/>
                            </a>
                        </div>

                    </div>
                </div>
            </div>
        </div>

    </motion.div>
  )
}

export default Contact