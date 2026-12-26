const Projectcard = ({ title, description, image, tech }) => {
  return (
    <div className='bg-dark-300 rounded-2xl p-6 hover:transition-transform hover:duration-300 hover:-translate-y-2 cursor-pointer overflow-hidden'>
        <img src={image} alt={title} className='w-full h-60 object-cover rounded-lg mb-4' />
        <div className='p-6'>
            <h3 className='text-xl font-bold mb-2'>{title}</h3>
            <p className='text-white/80 mb-4'>{description}</p>
            <div className='flex flex-wrap gap-2 mb-4'>
                {tech.map((techItem, index) => (
                    <span key={index} className='inline-block bg-purple text-white rounded-full px-3 py-1 text-sm font-semibold mr-2 mb-2'>
                        {techItem}
                    </span>
                ))} 
            </div>
            <div className='flex gap-2'>
                <a href='#' className='text-purple hover:text-purple-300 font-semibold transition-colors duration-300 text-center bg-purple-700 hover:bg-purple-800 py-2 px-4 rounded-md'>
                    View Project
                </a>
                <a href='#' className='text-purple hover:text-purple-300 font-semibold transition-colors duration-300 text-center bg-purple-700 hover:bg-purple-800 py-2 px-4 rounded-md'>
                    Source Code
                </a>
            </div>

        </div>

    </div>
  )
}

export default Projectcard